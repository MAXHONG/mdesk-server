//! Default mode accepts existing bindings only. An explicitly isolated MDesk
//! deployment can require device signatures for every registration and create IDs.
use super::*;
use hbb_common::rendezvous_proto::register_pk_response::Result as RegistrationResult;
use hbb_common::{
    anyhow::Context,
    tcp::{KxTranscript, KX_PARAMS_DOMAIN, KX_VERSION_LATEST},
};
use sodiumoxide::crypto::box_;

type Connection = Framed<TcpStream, BytesCodec>;
const HELLO_MS: u64 = 10_000;
const WRITE_MS: u64 = 5_000;
const PING_SECONDS: i32 = 10;
const QUEUE_LENGTH: usize = 8;
const PROOF_FIELD: u32 = 51001;

// Both ephemeral keys are already authenticated by the v1 exchange. Use the
// original wire bytes, including the server's signed high bit. Length-prefix
// every variable field so that IDs and UUIDs cannot be resegmented.
fn proof_message(server: &[u8], client: &[u8], rk: &RegisterPk) -> Vec<u8> {
    let mut out = b"MDesk/registration/v1\0".to_vec();
    for part in [server, client, rk.id.as_bytes(), &rk.uuid[..], &rk.pk[..]] {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn valid_proof(server: &[u8], client: &[u8], rk: &RegisterPk) -> bool {
    use hbb_common::protobuf::UnknownValueRef;
    if server.len() != 32 || client.len() != 32 || rk.id.len() > MAX_PEER_ID_LEN
        || rk.uuid.len() > 256 || !rk.old_id.is_empty() || rk.no_register_device
    {
        return false;
    }
    let Some(pk) = sign::PublicKey::from_slice(&rk.pk) else { return false };
    let Some(UnknownValueRef::LengthDelimited(bytes)) =
        rk.special_fields.unknown_fields().get(PROOF_FIELD) else { return false };
    let Ok(signature) = sign::Signature::from_bytes(bytes) else { return false };
    sign::verify_detached(&signature, &proof_message(server, client, rk), &pk)
}

async fn read_frame(conn: &mut Connection) -> ResultType<BytesMut> {
    Ok(timeout(HELLO_MS, conn.next())
        .await?
        .context("TCP peer closed")??)
}

async fn write_frame(conn: &mut Connection, bytes: Bytes) -> ResultType<()> {
    timeout(WRITE_MS, conn.send(bytes)).await??;
    Ok(())
}

/// Client-first messages are ordinary NAT/coordination requests. A registration
/// waits for our signed greeting. Only a completed v1 exchange can register.
pub(super) async fn negotiate(
    conn: &mut Connection,
    sk: &sign::SecretKey,
    signed_enrollment: bool,
) -> ResultType<(Option<Encrypt>, Option<BytesMut>)> {
    if let Ok(frame) = timeout(250, conn.next()).await {
        let first = frame.context("TCP peer closed")??;
        return Ok((None, Some(first)));
    }
    let (mut public, secret) = box_::gen_keypair();
    // This flag is part of the signed transcript in the RustDesk v1 protocol.
    public.0[31] |= 0x80;
    let mut params = KxParams {
        pk: public.0.to_vec().into(),
        version: KX_VERSION_LATEST,
        ..Default::default()
    };
    if signed_enrollment {
        params.special_fields.mut_unknown_fields().add_varint(PROOF_FIELD, 1);
    }
    let mut payload = KX_PARAMS_DOMAIN.to_vec();
    payload.extend_from_slice(&params.write_to_bytes()?);
    let mut hello = RendezvousMessage::new();
    hello.set_key_exchange(KeyExchange {
        version: KX_VERSION_LATEST,
        keys: vec![sign::sign(&public.0, sk).into()],
        signed_params: sign::sign(&payload, sk).into(),
        ..Default::default()
    });
    write_frame(conn, hello.write_to_bytes()?.into()).await?;

    let response = read_frame(conn).await?;
    let message = RendezvousMessage::parse_from_bytes(&response)?;
    let Some(rendezvous_message::Union::KeyExchange(exchange)) = message.union else {
        // Delayed client-first message. RegisterPk still gets NOT_SUPPORT here.
        return Ok((None, Some(response)));
    };
    if exchange.version != 1 || exchange.keys.len() != 2 {
        bail!("Expected a signed v1 key exchange");
    }
    let shared = Encrypt::decode(&exchange.keys[1], &exchange.keys[0], &secret)?;
    let mut cipher = Encrypt::new_split(
        shared,
        false,
        &KxTranscript {
            initiator_pk: &exchange.keys[0],
            responder_pk: &public.0,
            advertised: KX_VERSION_LATEST,
            picked: exchange.version,
        },
    )?;
    let mut first = read_frame(conn).await?;
    cipher.dec(&mut first)?;
    if signed_enrollment {
        let msg = RendezvousMessage::parse_from_bytes(&first)?;
        if let Some(rendezvous_message::Union::RegisterPk(rk)) = msg.union {
            if !valid_proof(&public.0, &exchange.keys[0], &rk) {
                let mut denied = RendezvousMessage::new();
                denied.set_register_pk_response(RegisterPkResponse {
                    result: RegistrationResult::NOT_DEPLOYED.into(),
                    ..Default::default()
                });
                write_frame(conn, cipher.enc(&denied.write_to_bytes()?).into()).await?;
                bail!("Device proof missing or invalid");
            }
        }
    }
    Ok((Some(cipher), Some(first)))
}

fn owns_registration(peer: &Peer, tx: &RegistrationTx) -> bool {
    peer.registration
        .as_ref()
        .is_some_and(|current| current.same_channel(tx))
}

impl RendezvousServer {
    pub(super) fn forward_to_peer(
        &self,
        msg: RendezvousMessage,
        route: PeerRoute,
    ) -> ResultType<()> {
        match route {
            PeerRoute::Udp(addr) => self.tx.send(Data::Msg(msg.into(), addr))?,
            PeerRoute::Tcp(sender) => sender
                .try_send(msg.into())
                .map_err(|_| hbb_common::anyhow::anyhow!("TCP registration queue unavailable"))?,
        }
        Ok(())
    }

    async fn bind_registration(
        &self,
        addr: SocketAddr,
        rk: &RegisterPk,
        tx: &RegistrationTx,
    ) -> Result<LockPeer, RegistrationResult> {
        use RegistrationResult::*;
        if !(6..=MAX_PEER_ID_LEN).contains(&rk.id.len())
            || rk.pk.len() != sign::PUBLICKEYBYTES
            || rk.uuid.is_empty()
            || rk.uuid.len() > 256
            || !rk.old_id.is_empty()
            || rk.no_register_device
        {
            return Err(INVALID_ID_FORMAT);
        }
        if !self
            .check_ip_blocker(&try_into_v4(addr).ip().to_string(), &rk.id)
            .await
        {
            return Err(TOO_FREQUENT);
        }
        // In strict mode negotiate() has verified the device proof for this
        // exact encrypted frame. Never overwrite a binding. The database's
        // unique index arbitrates concurrent claims, then re-read the winner.
        let db = &self.pm.db;
        let stored = match db.get_peer(&rk.id).await.map_err(|_| SERVER_ERROR)? {
            Some(record) => record,
            None if self.inner.signed_enrollment => {
                if !(6..=16).contains(&rk.id.len()) || !rk.id.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(INVALID_ID_FORMAT);
                }
                let result = db.insert_peer(&rk.id, &rk.uuid, &rk.pk, "{}").await;
                let winner = db.get_peer(&rk.id).await.map_err(|_| SERVER_ERROR)?;
                if result.is_err() && winner.is_none() {
                    return Err(SERVER_ERROR);
                }
                winner.ok_or(SERVER_ERROR)?
            }
            None => return Err(NOT_DEPLOYED),
        };
        if stored.status == Some(0)
            || stored.uuid.as_slice() != &rk.uuid[..]
            || stored.pk.as_slice() != &rk.pk[..]
        {
            return Err(NOT_DEPLOYED);
        }
        let peer = self.pm.get(&rk.id).await.ok_or(SERVER_ERROR)?;
        {
            let mut p = peer.write().await;
            if p.uuid != rk.uuid || p.pk != rk.pk || p.guid != stored.guid {
                return Err(NOT_DEPLOYED);
            }
            if p.reg_pk.1.elapsed().as_secs() > 6 {
                p.reg_pk.0 = 0;
            } else if p.reg_pk.0 > 2 {
                return Err(TOO_FREQUENT);
            }
            p.reg_pk = (p.reg_pk.0 + 1, Instant::now());
            p.socket_addr = addr;
            p.last_reg_time = Instant::now();
            p.registration = Some(tx.clone());
        }
        Ok(peer)
    }

    pub(super) async fn serve_registration(
        &self,
        mut conn: Connection,
        mut cipher: Encrypt,
        addr: SocketAddr,
        rk: RegisterPk,
    ) -> ResultType<()> {
        let (tx, mut rx) = mpsc::channel(QUEUE_LENGTH);
        let bound = self.bind_registration(addr, &rk, &tx).await;
        let mut response = RendezvousMessage::new();
        response.set_register_pk_response(RegisterPkResponse {
            result: bound
                .as_ref()
                .err()
                .copied()
                .unwrap_or(RegistrationResult::OK)
                .into(),
            keep_alive: PING_SECONDS,
            ..Default::default()
        });
        let result = async {
            let reply = cipher.enc(&response.write_to_bytes()?);
            write_frame(&mut conn, reply.into()).await?;
            if let Ok(peer) = &bound {
                registration_loop(&mut conn, &mut cipher, peer, &tx, &mut rx).await?;
            }
            Ok(())
        }
        .await;
        // A reconnect or a verified UDP registration may already own the ID.
        if let Ok(peer) = bound {
            let mut peer = peer.write().await;
            if owns_registration(&peer, &tx) {
                peer.registration = None;
                peer.last_reg_time = get_expired_time();
                peer.socket_addr.set_port(0);
            }
        }
        result
    }
}

async fn registration_loop(
    conn: &mut Connection,
    cipher: &mut Encrypt,
    peer: &LockPeer,
    tx: &RegistrationTx,
    rx: &mut mpsc::Receiver<Box<RendezvousMessage>>,
) -> ResultType<()> {
    let mut timer = interval(Duration::from_secs(PING_SECONDS as u64));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    timer.tick().await;
    let mut awaiting_echo = false;
    loop {
        tokio::select! {
            _ = timer.tick() => {
                if awaiting_echo || !owns_registration(&*peer.read().await, tx) {
                    break;
                }
                // The native heartbeat is an empty transport frame. It does
                // not consume an application message sequence number.
                write_frame(conn, Bytes::new()).await?;
                awaiting_echo = true;
            }
            frame = conn.next() => {
                let Some(Ok(frame)) = frame else { break };
                if !frame.is_empty() || !awaiting_echo {
                    break;
                }
                let mut p = peer.write().await;
                if !owns_registration(&p, tx) {
                    break;
                }
                p.last_reg_time = Instant::now();
                awaiting_echo = false;
            }
            msg = rx.recv() => {
                let Some(msg) = msg else { break };
                if !owns_registration(&*peer.read().await, tx) {
                    break;
                }
                write_frame(conn, cipher.enc(&msg.write_to_bytes()?).into()).await?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
