use super::*;
use sodiumoxide::crypto::secretbox;

const ID: &str = "12345678";
const RELAY: &str = "relay.example.test:21117";

fn enrollment() -> RegisterPk {
    RegisterPk {
        id: ID.to_owned(),
        uuid: Bytes::from_static(b"test-device"),
        pk: vec![7u8; sign::PUBLICKEYBYTES].into(),
        ..Default::default()
    }
}

async fn server(
    enabled: bool,
) -> (
    RendezvousServer,
    sign::PublicKey,
    tempfile::TempDir,
    Receiver,
) {
    sodiumoxide::init().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peers.sqlite3");
    let pm = PeerMap::open(path.to_str().unwrap()).await.unwrap();
    let rk = enrollment();
    pm.db.insert_peer(ID, &rk.uuid, &rk.pk, "{}").await.unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let (public, secret) = sign::gen_keypair();
    let server = RendezvousServer {
        tcp_punch: Default::default(),
        pm,
        tx,
        relay_servers: Arc::new(vec![RELAY.to_owned()]),
        relay_servers0: Default::default(),
        rendezvous_servers: Default::default(),
        inner: Arc::new(Inner {
            serial: 0,
            version: String::new(),
            software_url: String::new(),
            mask: None,
            local_ip: String::new(),
            sk: Some(secret),
            tcp_registration: enabled,
            signed_enrollment: false,
        }),
    };
    (server, public, dir, rx)
}

async fn connect(rs: &RendezvousServer) -> (FramedStream, tokio::task::JoinHandle<ResultType<()>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut rs = rs.clone();
    let task = tokio::spawn(async move {
        let (socket, remote) = listener.accept().await?;
        rs.handle_listener_inner(socket, remote, "test-key", false)
            .await
    });
    let client = FramedStream::new(addr, None, 3000).await.unwrap();
    (client, task)
}

async fn recv(client: &mut FramedStream) -> RendezvousMessage {
    let bytes = client.next_timeout(3000).await.unwrap().unwrap();
    RendezvousMessage::parse_from_bytes(&bytes).unwrap()
}

// Exercise the client side of the v1 wire protocol independently of negotiate().
async fn exchange(client: &mut FramedStream, public: &sign::PublicKey) -> (Vec<u8>, [u8; 32], bool) {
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
    let signed = matches!(params.special_fields.unknown_fields().get(PROOF_FIELD),
        Some(hbb_common::protobuf::UnknownValueRef::Varint(1)));
    (pk, local.0, signed)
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
async fn plaintext_cannot_register_and_disabled_server_keeps_legacy_nat() {
    for enabled in [false, true] {
        let (rs, _, _dir, _rx) = server(enabled).await;
        let (mut client, task) = connect(&rs).await;
        assert_eq!(
            register(&mut client, enrollment()).await,
            RegistrationResult::NOT_SUPPORT
        );
        task.await.unwrap().unwrap();
        let (mut client, task) = connect(&rs).await;
        let mut nat = RendezvousMessage::new();
        nat.set_test_nat_request(TestNatRequest::new());
        client.send(&nat).await.unwrap();
        let Some(rendezvous_message::Union::TestNatResponse(response)) =
            recv(&mut client).await.union
        else {
            panic!("missing NAT response");
        };
        assert_eq!(response.port, client.local_addr().port() as i32);
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn registration_requires_an_existing_matching_device() {
    let (rs, pk, _dir, _rx) = server(true).await;
    for index in 0..3 {
        let mut rk = enrollment();
        match index {
            0 => rk.id = "unknown0".into(),
            1 => rk.pk = vec![9; 32].into(),
            _ => rk.uuid = Bytes::from_static(b"other-device"),
        }
        let (mut client, task) = connect(&rs).await;
        exchange(&mut client, &pk).await;
        assert_eq!(
            register(&mut client, rk).await,
            RegistrationResult::NOT_DEPLOYED
        );
        task.await.unwrap().unwrap();
    }
    assert!(rs.pm.get("unknown0").await.is_none());
    let record = rs.pm.db.get_peer(ID).await.unwrap().unwrap();
    assert_eq!(record.pk[..], enrollment().pk[..]);
}

#[tokio::test]
async fn encrypted_registration_routes_punch_and_relay_and_survives_reconnect() {
    let (mut rs, pk, _dir, mut udp) = server(true).await;
    let (mut old, old_task) = connect(&rs).await;
    exchange(&mut old, &pk).await;
    assert_eq!(
        register(&mut old, enrollment()).await,
        RegistrationResult::OK
    );
    let (mut client, task) = connect(&rs).await;
    exchange(&mut client, &pk).await;
    assert_eq!(
        register(&mut client, enrollment()).await,
        RegistrationResult::OK
    );
    drop(old);
    old_task.await.unwrap().unwrap();
    let peer = rs.pm.get(ID).await.unwrap();
    assert_eq!(peer.read().await.socket_addr, client.local_addr());
    let controller: SocketAddr = "192.0.2.4:33001".parse().unwrap();
    rs.handle_tcp_punch_hole_request(
        controller,
        PunchHoleRequest {
            id: ID.into(),
            licence_key: "test-key".into(),
            ..Default::default()
        },
        "test-key",
        false,
    )
    .await
    .unwrap();
    let Some(rendezvous_message::Union::PunchHole(punch)) = recv(&mut client).await.union else {
        panic!("missing punch");
    };
    assert_eq!(punch.relay_server, RELAY);
    let mut request = RendezvousMessage::new();
    request.set_request_relay(RequestRelay {
        id: ID.into(),
        uuid: "test-session".into(),
        relay_server: RELAY.into(),
        token: "private".into(),
        ..Default::default()
    });
    let mut sink = None;
    assert!(
        rs.handle_tcp(
            &request.write_to_bytes().unwrap(),
            &mut sink,
            controller,
            "test-key",
            false
        )
        .await
    );
    let Some(rendezvous_message::Union::RequestRelay(relay)) = recv(&mut client).await.union else {
        panic!("missing relay request");
    };
    assert!(relay.token.is_empty());
    assert_eq!(relay.uuid, "test-session");
    assert!(udp.try_recv().is_err());
    drop(client);
    task.await.unwrap().unwrap();
    let p = peer.read().await;
    assert!(p.registration.is_none());
    assert!(p.last_reg_time.elapsed().as_millis() >= REG_TIMEOUT as u128);
}

#[tokio::test]
async fn heartbeat_refreshes_only_a_live_registration_and_missing_echo_expires_it() {
    let (rs, pk, _dir, _rx) = server(true).await;
    let (mut client, task) = connect(&rs).await;
    exchange(&mut client, &pk).await;
    assert_eq!(
        register(&mut client, enrollment()).await,
        RegistrationResult::OK
    );
    let peer = rs.pm.get(ID).await.unwrap();
    let before = peer.read().await.last_reg_time;
    let ping = client.next_timeout(15000).await.unwrap().unwrap();
    assert!(ping.is_empty());
    client.send_bytes(Bytes::new()).await.unwrap();
    timeout(2000, async {
        while peer.read().await.last_reg_time == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let ping = client.next_timeout(15000).await.unwrap().unwrap();
    assert!(ping.is_empty());
    timeout(15000, task).await.unwrap().unwrap().unwrap();
    let p = peer.read().await;
    assert!(p.registration.is_none());
    assert!(p.last_reg_time.elapsed().as_millis() >= REG_TIMEOUT as u128);
}

#[tokio::test]
async fn verified_udp_can_reclaim_route_and_controller_key_is_still_checked() {
    let (mut rs, pk, _dir, mut udp) = server(true).await;
    let (mut client, task) = connect(&rs).await;
    exchange(&mut client, &pk).await;
    assert_eq!(
        register(&mut client, enrollment()).await,
        RegistrationResult::OK
    );
    let (mut controller, watcher) = connect(&rs).await;
    exchange(&mut controller, &pk).await;
    let mut request = RendezvousMessage::new();
    request.set_punch_hole_request(PunchHoleRequest {
        id: ID.to_owned(),
        licence_key: "wrong-key".into(),
        ..Default::default()
    });
    controller.send(&request).await.unwrap();
    let Some(rendezvous_message::Union::PunchHoleResponse(response)) =
        recv(&mut controller).await.union
    else {
        panic!("missing failure");
    };
    assert_eq!(
        response.failure.enum_value().unwrap(),
        punch_hole_response::Failure::LICENSE_MISMATCH
    );
    drop(controller);
    watcher.await.unwrap().unwrap();

    let mut socket = FramedSocket::new("127.0.0.1:0").await.unwrap();
    let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = other.local_addr().unwrap();
    let mut msg = RendezvousMessage::new();
    msg.set_register_peer(RegisterPeer {
        id: ID.into(),
        ..Default::default()
    });
    rs.handle_udp(
        &BytesMut::from(msg.write_to_bytes().unwrap().as_slice()),
        addr,
        &mut socket,
        "test-key",
    )
    .await
    .unwrap();
    let peer = rs.pm.get(ID).await.unwrap();
    assert!(peer.read().await.registration.is_some());
    msg.set_register_pk(enrollment());
    rs.handle_udp(
        &BytesMut::from(msg.write_to_bytes().unwrap().as_slice()),
        addr,
        &mut socket,
        "test-key",
    )
    .await
    .unwrap();
    drop(client);
    task.await.unwrap().unwrap();
    let p = peer.read().await;
    assert!(p.registration.is_none());
    assert_eq!(p.socket_addr, addr);
    rs.forward_to_peer(RendezvousMessage::new(), p.route())
        .unwrap();
    assert!(matches!(udp.try_recv(), Ok(Data::Msg(_, target)) if target == addr));
}

fn device_proof(
    rk: &RegisterPk,
    secret: &sign::SecretKey,
    session: &(Vec<u8>, [u8; 32], bool),
) -> RegisterPk {
    assert!(session.2);
    // Independent serialization, as produced by the MDesk client.
    let mut data = b"MDesk/registration/v1\0".to_vec();
    for part in [&session.0[..], &session.1[..], rk.id.as_bytes(), &rk.uuid, &rk.pk] {
        data.extend_from_slice(&(part.len() as u32).to_be_bytes());
        data.extend_from_slice(part);
    }
    let mut record = rk.clone();
    record.special_fields.mut_unknown_fields().add_length_delimited(
        51001, sign::sign_detached(&data, secret).to_bytes().to_vec(),
    );
    record
}

#[tokio::test]
async fn signed_first_enrollment_reconnect_and_ownership() {
    let (mut rs, public, _dir, _rx) = server(true).await;
    Arc::make_mut(&mut rs.inner).signed_enrollment = true;
    let (pk, sk) = sign::gen_keypair();
    let mut device = enrollment();
    device.id = "1234500001".into();
    device.pk = pk.0.to_vec().into();
    assert!(rs.pm.db.get_peer(&device.id).await.unwrap().is_none());
    let (mut first, task) = connect(&rs).await;
    let binding = exchange(&mut first, &public).await;
    let signed = device_proof(&device, &sk, &binding);
    assert_eq!(register(&mut first, signed.clone()).await, RegistrationResult::OK);
    let stored = rs.pm.db.get_peer(&device.id).await.unwrap().unwrap();
    assert_eq!(stored.pk, device.pk);
    drop(first);
    task.await.unwrap().unwrap();

    // A captured proof cannot be used in a different session.
    let (mut next, task) = connect(&rs).await;
    let _ = exchange(&mut next, &public).await;
    assert_eq!(register(&mut next, signed).await, RegistrationResult::NOT_DEPLOYED);
    assert!(task.await.unwrap().is_err());

    let (mut next, task) = connect(&rs).await;
    let session = exchange(&mut next, &public).await;
    let (other_pk, other_sk) = sign::gen_keypair();
    let mut other = device.clone();
    other.pk = other_pk.0.to_vec().into();
    let claim = device_proof(&other, &other_sk, &session);
    assert_eq!(register(&mut next, claim).await, RegistrationResult::NOT_DEPLOYED);
    task.await.unwrap().unwrap();

    let (mut next, task) = connect(&rs).await;
    let session = exchange(&mut next, &public).await;
    assert_eq!(register(&mut next, device_proof(&device, &sk, &session)).await,
        RegistrationResult::OK);
    assert_eq!(rs.pm.db.get_peer(&device.id).await.unwrap().unwrap().guid, stored.guid);
    drop(next);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn signed_mode_rejects_unsigned_udp_and_modified_claims() {
    let (mut rs, public, _dir, _rx) = server(true).await;
    Arc::make_mut(&mut rs.inner).signed_enrollment = true;
    let (pk, sk) = sign::gen_keypair();
    let mut device = enrollment();
    device.id = "1234500002".into();
    device.pk = pk.0.to_vec().into();
    let mut udp = FramedSocket::new("127.0.0.1:0").await.unwrap();
    let dest = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut req = RendezvousMessage::new();
    req.set_register_pk(device.clone());
    rs.handle_udp(&BytesMut::from(&req.write_to_bytes().unwrap()[..]),
        dest.local_addr().unwrap(), &mut udp, "test-key").await.unwrap();
    for modified in [false, true] {
        let (mut client, task) = connect(&rs).await;
        let binding = exchange(&mut client, &public).await;
        let record = if modified {
            let mut record = device_proof(&device, &sk, &binding);
            record.uuid = Bytes::from_static(b"other");
            record
        } else {
            device.clone()
        };
        assert_eq!(register(&mut client, record).await, RegistrationResult::NOT_DEPLOYED);
        assert!(task.await.unwrap().is_err());
    }
    assert!(rs.pm.db.get_peer(&device.id).await.unwrap().is_none());
    assert!(rs.pm.get_in_memory(&device.id).await.is_none());
}

#[tokio::test]
async fn compatible_mode_never_advertises_first_enrollment() {
    let (rs, public, _dir, _rx) = server(true).await;
    let (mut client, task) = connect(&rs).await;
    assert!(!exchange(&mut client, &public).await.2);
    let mut device = enrollment();
    device.id = "1234500003".into();
    assert_eq!(register(&mut client, device.clone()).await, RegistrationResult::NOT_DEPLOYED);
    task.await.unwrap().unwrap();
    assert!(rs.pm.db.get_peer(&device.id).await.unwrap().is_none());
}
