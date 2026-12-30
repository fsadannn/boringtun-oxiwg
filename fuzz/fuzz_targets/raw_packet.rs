//! Arbitrary bytes from the network into a tunnel in the middle of everything: with a session,
//! a handshake in flight and packets queued. Nothing may panic and nothing may get through.
#![no_main]

use std::cell::RefCell;

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use libfuzzer_sys::fuzz_target;

struct State {
    tun: Tunn,
    key: StaticSecret,
    session: u32,
}

fn state() -> State {
    let (ka, kb) = (StaticSecret::from([1; 32]), StaticSecret::from([2; 32]));
    let (pa, pb) = (PublicKey::from(&ka), PublicKey::from(&kb));
    let mut a = Tunn::new(ka.clone(), pb, None, Some(25), 1, None);
    let mut b = Tunn::new(kb, pa, None, None, 2, None);
    let mut buf = vec![0; 2048];
    let mut net = |r: TunnResult| match r {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        other => panic!("{other:?}"),
    };
    let init = net(a.format_handshake_initiation(&mut buf, false));
    let resp = net(b.decapsulate(None, &init, &mut buf));
    net(a.decapsulate(None, &resp, &mut buf));
    let session = a.sending_session().unwrap().index();
    net(a.format_handshake_initiation(&mut buf, false));
    State {
        tun: a,
        key: ka,
        session,
    }
}

thread_local!(static STATE: RefCell<State> = RefCell::new(state()));

fuzz_target!(|input: (bool, &[u8])| {
    let (aim, data) = input;
    STATE.with(|s| {
        let s = &mut *s.borrow_mut();
        let mut data = data.to_vec();
        // Half of the time, a data message for the live session, so it reaches decryption.
        if aim && data.len() >= 16 {
            data[..4].copy_from_slice(&4u32.to_le_bytes());
            data[4..8].copy_from_slice(&s.session.to_le_bytes());
        }
        let mut dst = vec![0; 65536];
        if data.is_empty() {
            return;
        }
        match s
            .tun
            .decapsulate(Some([192, 0, 2, 1].into()), &data, &mut dst)
        {
            TunnResult::Err(_) => {}
            other => panic!("forged packet accepted: {other:?}"),
        }
        match Tunn::parse_incoming_packet(&data) {
            Ok(Packet::PacketData(p)) => {
                if let Some(session) = s.tun.receiving_session(p.receiver_idx) {
                    assert!(matches!(session.open(p, &mut dst), TunnResult::Err(_)));
                }
            }
            Ok(Packet::HandshakeInit(p)) => {
                let _ = parse_handshake_anon(&s.key, &PublicKey::from(&s.key), &p);
            }
            _ => {}
        }
        let _ = Tunn::dst_address(&data);
    });
});
