#[path = "docker/mdesk_client.inc"]
mod integration;
use hbb_common::rendezvous_proto::register_pk_response::Result as RegistrationResult;
use hbb_common::{
    bytes::Bytes,
    protobuf::Message as _,
    rendezvous_proto::*,
    tcp::{FramedStream, KxTranscript, KX_PARAMS_DOMAIN},
    tokio,
};
use sodiumoxide::crypto::{box_, secretbox, sign};
use std::time::Duration;
const PING_SECONDS: i32 = 10;
async fn recv(client: &mut FramedStream) -> RendezvousMessage {
    let bytes = client.next_timeout(3000).await.unwrap().unwrap();
    RendezvousMessage::parse_from_bytes(&bytes).unwrap()
}

// Exercise the client side of the v1 wire protocol independently of negotiate().
async fn exchange(
    client: &mut FramedStream,
    public: &sign::PublicKey,
) -> integration::RegistrationBinding {
    let Some(rendezvous_message::Union::KeyExchange(kx)) = recv(client).await.union else {
        panic!("missing key exchange");
    };
    let pk = sign::verify(&kx.keys[0], public).unwrap();
    let params = sign::verify(&kx.signed_params, public).unwrap();
    let params =
        KxParams::parse_from_bytes(params.strip_prefix(KX_PARAMS_DOMAIN).unwrap()).unwrap();
    assert_eq!(params.pk[..], pk[..]);
    assert_ne!(pk[31] & 0x80, 0);
    assert_eq!(params.version, kx.version);
    assert!(integration::advertised(&params));
    assert_eq!(kx.version, 1);
    let (local, secret) = box_::gen_keypair();
    let shared = secretbox::gen_key();
    let remote = box_::PublicKey::from_slice(&pk).unwrap();
    let sealed = box_::seal(
        &shared.0,
        &box_::Nonce([0; box_::NONCEBYTES]),
        &remote,
        &secret,
    );
    let mut response = RendezvousMessage::new();
    response.set_key_exchange(KeyExchange {
        keys: vec![local.0.to_vec().into(), sealed.into()],
        version: 1,
        ..Default::default()
    });
    client.send(&response).await.unwrap();
    client
        .set_key_split(
            shared,
            true,
            &KxTranscript {
                initiator_pk: &local.0,
                responder_pk: &pk,
                advertised: kx.version,
                picked: 1,
            },
        )
        .unwrap();
    integration::RegistrationBinding::new(pk.as_slice().try_into().unwrap(), &local.0).unwrap()
}

async fn register(client: &mut FramedStream, rk: RegisterPk) -> RegistrationResult {
    let mut msg = RendezvousMessage::new();
    msg.set_register_pk(rk);
    client.send(&msg).await.unwrap();
    let Some(rendezvous_message::Union::RegisterPkResponse(reply)) = recv(client).await.union
    else {
        panic!("missing registration response");
    };
    if reply.result.enum_value().unwrap() == RegistrationResult::OK {
        assert_eq!(reply.keep_alive, PING_SECONDS);
    }
    reply.result.enum_value().unwrap()
}

#[tokio::test]
async fn enroll_reconnect_signal_and_relay() {
    sodiumoxide::init().unwrap();
    let root = std::env::var("PAIR_ROOT").unwrap();
    let key = std::fs::read_to_string(std::path::Path::new(&root).join("id_ed25519.pub")).unwrap();
    let server_pk = sign::PublicKey::from_slice(&base64::decode(key.trim()).unwrap()).unwrap();
    let port = std::env::var("PAIR_PORT").unwrap().parse::<u16>().unwrap();
    let host = format!("127.0.0.1:{port}");
    let address = host.as_str();
    let relay_port = std::env::var("PAIR_RELAY_PORT")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let relay = format!("127.0.0.1:{}", relay_port);
    let (pk, sk) = sign::gen_keypair();
    let mut rk = RegisterPk {
        id: "1040000311".to_owned(),
        uuid: uuid::Uuid::new_v4().as_bytes().to_vec().into(),
        pk: pk.0.to_vec().into(),
        ..Default::default()
    };
    for pass in 0..2 {
        let mut prior = FramedStream::new(address, None, 6000).await.unwrap();
        let binding = exchange(&mut prior, &server_pk).await;
        let mut record = rk.clone();
        binding.attach(&mut record, &sk.0).unwrap();
        assert_eq!(register(&mut prior, record).await, RegistrationResult::OK);
        println!(
            "signed TCP registration pass {} accepted with no UDP",
            pass + 1
        );
    }
    let mut client = FramedStream::new(address, None, 6000).await.unwrap();
    let binding = exchange(&mut client, &server_pk).await;
    binding.attach(&mut rk, &sk.0).unwrap();
    assert_eq!(
        register(&mut client, rk.clone()).await,
        RegistrationResult::OK
    );
    println!("signed TCP registration after second disconnect accepted");
    let mut controller = FramedStream::new(address, None, 6000).await.unwrap();
    let mut msg = RendezvousMessage::new();
    msg.set_punch_hole_request(PunchHoleRequest {
        id: rk.id.clone(),
        licence_key: key.trim().to_owned(),
        ..Default::default()
    });
    controller.send(&msg).await.unwrap();
    let message = recv(&mut client).await;
    assert!(matches!(
        message.union,
        Some(rendezvous_message::Union::PunchHole(_))
            | Some(rendezvous_message::Union::FetchLocalAddr(_))
    ));
    println!("ID coordination signal received on registered channel");
    let mut relay_control = FramedStream::new(address, None, 6000).await.unwrap();
    exchange(&mut relay_control, &server_pk).await;
    let token = uuid::Uuid::new_v4().to_string();
    let mut request = RendezvousMessage::new();
    request.set_request_relay(RequestRelay {
        id: rk.id.clone(),
        uuid: token.clone(),
        secure: true,
        relay_server: relay.as_str().to_owned(),
        ..Default::default()
    });
    relay_control.send(&request).await.unwrap();
    let incoming = recv(&mut client).await;
    let Some(rendezvous_message::Union::RequestRelay(rr)) = incoming.union else {
        panic!("relay request missing")
    };
    assert_eq!(rr.uuid, token);
    assert_eq!(rr.id, rk.id);
    assert!(rr.secure);
    let mut reply = RendezvousMessage::new();
    reply.set_relay_response(RelayResponse {
        socket_addr: rr.socket_addr,
        ..Default::default()
    });
    let mut ack = FramedStream::new(address, None, 6000).await.unwrap();
    ack.send(&reply).await.unwrap();
    let response = recv(&mut relay_control).await;
    assert!(matches!(
        response.union,
        Some(rendezvous_message::Union::RelayResponse(_))
    ));
    println!("signed relay request and response ok");
    let mut relay_request = RendezvousMessage::new();
    relay_request.set_request_relay(RequestRelay {
        uuid: token,
        licence_key: key.trim().to_owned(),
        id: std::mem::take(&mut rk.id),
        ..Default::default()
    });
    let mut a = FramedStream::new(relay.as_str(), None, 6000).await.unwrap();
    let mut b = FramedStream::new(relay.as_str(), None, 6000).await.unwrap();
    a.send(&relay_request).await.unwrap();
    b.send(&relay_request).await.unwrap();
    tokio::time::sleep(Duration::from_millis(700)).await;
    let message = Bytes::from_static(b"mdesk-test");
    a.send_bytes(message.clone()).await.unwrap();
    assert_eq!(b.next_timeout(4000).await.unwrap().unwrap(), message);
    b.send_bytes(message.clone()).await.unwrap();
    assert_eq!(a.next_timeout(4000).await.unwrap().unwrap(), message);
    println!("two-way relay test payload ok");
    // A short startup check misses watchdog exits after 12 seconds.
    for _ in 0..3 {
        let beat = client.next_timeout(14000).await.unwrap().unwrap();
        assert!(beat.is_empty());
        client.send_bytes(Bytes::new()).await.unwrap();
    }
    println!("three server heartbeat cycles ok");
}
