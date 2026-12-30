// Copyright (c) 2026 OxiWG contributors.
// SPDX-License-Identifier: BSD-3-Clause

//! Regression tests for the fork's security review of 2026-12-30: each one is an attack or a
//! misuse that worked before the fix next to it.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use super::rate_limiter::RateLimiter;
use super::*;
use crate::x25519::{PublicKey, StaticSecret};

fn network(result: TunnResult) -> Vec<u8> {
    match result {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        other => panic!("expected a packet for the network, got {other:?}"),
    }
}

/// Handshake timestamps are rounded down to 2^24 ns, so step past that between initiations.
fn next_timestamp() {
    advance(Duration::from_millis(20));
}

fn advance(time: Duration) {
    #[cfg(feature = "mock-instant")]
    mock_instant::MockClock::advance(time);
    #[cfg(not(feature = "mock-instant"))]
    std::thread::sleep(time);
}

fn pair(limiter: impl Fn(&PublicKey) -> Option<Arc<RateLimiter>>) -> (Tunn, Tunn) {
    let (ka, kb) = (StaticSecret::random(), StaticSecret::random());
    let (pa, pb) = (PublicKey::from(&ka), PublicKey::from(&kb));
    let (la, lb) = (limiter(&pa), limiter(&pb));
    (
        Tunn::new(ka, pb, None, None, 1, la),
        Tunn::new(kb, pa, None, None, 2, lb),
    )
}

fn handshake(a: &mut Tunn, b: &mut Tunn) {
    let mut buf = vec![0u8; 2048];
    next_timestamp();
    let init = network(a.format_handshake_initiation(&mut buf, true));
    let resp = network(b.decapsulate(None, &init, &mut buf));
    let keepalive = network(a.decapsulate(None, &resp, &mut buf));
    assert!(matches!(
        b.decapsulate(None, &keepalive, &mut buf),
        TunnResult::Done
    ));
}

/// An IPv4 packet whose header says it is `total_len` bytes long.
fn ipv4(len: usize, total_len: u16) -> Vec<u8> {
    let mut packet = vec![0u8; len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    packet
}

fn carries(from: &mut Tunn, to: &mut Tunn) -> bool {
    let mut buf = vec![0u8; 2048];
    let TunnResult::WriteToNetwork(msg) = from.encapsulate(&ipv4(40, 40), &mut buf) else {
        return false;
    };
    let msg = msg.to_vec();
    matches!(
        to.decapsulate(None, &msg, &mut buf),
        TunnResult::WriteToTunnelV4(..)
    )
}

/// A limiter shared by several tunnels is not reset by any of them. Nothing said the caller had
/// to, so after `limit` handshakes it asked for cookies forever.
#[test]
fn shared_rate_limiter_recovers_by_itself() {
    let (mut a, mut b) = pair(|key| Some(Arc::new(RateLimiter::new(key, 3))));
    let from = Some(IpAddr::from([192, 0, 2, 1]));
    let mut buf = vec![0u8; 2048];
    let mut cookies = 0;
    for _ in 0..5 {
        next_timestamp();
        let init = network(a.format_handshake_initiation(&mut buf, true));
        let answer = network(b.decapsulate(from, &init, &mut buf));
        if matches!(
            Tunn::parse_incoming_packet(&answer),
            Ok(Packet::PacketCookieReply(_))
        ) {
            cookies += 1;
        }
    }
    assert_eq!(cookies, 2, "the limit applies within one second");

    advance(Duration::from_millis(1100));
    let init = network(a.format_handshake_initiation(&mut buf, true));
    let answer = network(b.decapsulate(from, &init, &mut buf));
    assert!(matches!(
        Tunn::parse_incoming_packet(&answer),
        Ok(Packet::HandshakeResponse(_))
    ));
}

/// Anyone who sees a handshake message can make a cookie reply for it (its key is derived from
/// public data). It must be accepted once, and must not count as hearing from the peer.
#[test]
fn cookie_reply_is_not_proof_of_life_and_works_once() {
    let (ka, kb) = (StaticSecret::random(), StaticSecret::random());
    let pb = PublicKey::from(&kb);
    let mut a = Tunn::new(ka, pb, None, None, 1, None);
    let mut buf = vec![0u8; 2048];
    let init = network(a.format_handshake_initiation(&mut buf, false));

    // The attacker only knows B's public key and the initiation it sniffed.
    let forger = RateLimiter::new(&pb, 0);
    let mut reply = vec![0u8; 64];
    let from = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
    let reply = match forger.verify_packet(from, &init, &mut reply) {
        Err(TunnResult::WriteToNetwork(p)) => p.to_vec(),
        other => panic!("expected a cookie reply, got {other:?}"),
    };

    let before = a.timers[TimerName::TimeLastPacketReceived];
    advance(Duration::from_millis(50));
    a.update_timers(&mut buf);
    assert!(matches!(
        a.decapsulate(None, &reply, &mut buf),
        TunnResult::Done
    ));
    assert_eq!(a.timers[TimerName::TimeLastPacketReceived], before);
    assert!(matches!(
        a.decapsulate(None, &reply, &mut buf),
        TunnResult::Err(WireGuardError::UnexpectedPacket)
    ));
}

/// A peer can put any length in the IP header. Shorter than the header itself is not a packet.
#[test]
fn inner_packet_shorter_than_its_header_is_rejected() {
    let (mut a, mut b) = pair(|_| None);
    handshake(&mut a, &mut b);
    let mut buf = vec![0u8; 2048];
    for total_len in [0, 1, 19] {
        let msg = network(a.encapsulate(&ipv4(40, total_len), &mut buf));
        assert!(matches!(
            b.decapsulate(None, &msg, &mut buf),
            TunnResult::Err(WireGuardError::InvalidPacket)
        ));
    }
    assert!(carries(&mut a, &mut b));
}

/// `note_received` for a session that is gone (it expired or was replaced while its packets were
/// being decrypted on another thread) must not make its empty slot the current session.
#[test]
fn note_received_for_a_gone_session_keeps_the_current_one() {
    let (mut a, mut b) = pair(|_| None);
    handshake(&mut a, &mut b);
    let old = a.sending_session().unwrap().index();
    handshake(&mut a, &mut b);
    let current = a.sending_session().unwrap().index();
    assert_ne!(old, current);

    a.sessions[old as usize % N_SESSIONS] = None;
    a.note_received(old, 100);
    assert_eq!(a.sending_session().map(|s| s.index()), Some(current));
    assert!(carries(&mut a, &mut b));
}

/// The responder's new session must not take the place of the one in use: if the response is
/// lost, both sides still have to understand each other.
#[test]
fn unconfirmed_session_does_not_replace_the_current_one() {
    let (mut a, mut b) = pair(|key| Some(Arc::new(RateLimiter::new(key, 10_000))));
    let mut buf = vec![0u8; 2048];
    for used in 0..2 * N_SESSIONS {
        handshake(&mut a, &mut b);
        for _ in 0..used {
            // B's own attempts, lost on the way: each uses up one session index.
            let _ = network(b.format_handshake_initiation(&mut buf, true));
        }
        next_timestamp();
        let init = network(a.format_handshake_initiation(&mut buf, true));
        let _lost = network(b.decapsulate(None, &init, &mut buf));
        assert!(carries(&mut a, &mut b), "{used} indexes used");
        assert!(carries(&mut b, &mut a), "{used} indexes used");
    }
}

/// Refused packets must not push the nonce counter past 2^64, back to nonces already used.
#[test]
fn nonce_counter_never_wraps() {
    let (mut a, mut b) = pair(|_| None);
    handshake(&mut a, &mut b);
    let s = a.sending_session().unwrap();
    s.set_sending_counter(REJECT_AFTER_MESSAGES - 1);
    let mut buf = vec![0u8; 2048];
    let ip = ipv4(40, 40);
    assert!(s.seal(&ip, &mut buf).is_some());
    for _ in 0..20_000 {
        assert!(s.seal(&ip, &mut buf).is_none());
    }
}

/// REJECT_AFTER_TIME holds even if `update_timers` was not called in the meantime, as when a
/// phone wakes up: neither side may use the old keys.
#[test]
#[cfg(feature = "mock-instant")]
fn old_session_is_refused_without_a_timer_call() {
    let (mut a, mut b) = pair(|_| None);
    handshake(&mut a, &mut b);
    let mut buf = vec![0u8; 2048];
    let msg = network(a.encapsulate(&ipv4(40, 40), &mut buf));

    advance(Duration::from_secs(181));
    assert!(matches!(
        b.decapsulate(None, &msg, &mut buf),
        TunnResult::Err(WireGuardError::NoCurrentSession)
    ));
    let out = network(a.encapsulate(&ipv4(40, 40), &mut buf));
    assert!(matches!(
        Tunn::parse_incoming_packet(&out),
        Ok(Packet::HandshakeInit(_))
    ));
}

/// A packet right after a long time without `update_timers` (a phone waking up) starts a
/// handshake. Its attempts were counted from the last timer call, so the next one gave up, threw
/// the packet away and the peer's answer was refused.
#[test]
#[cfg(feature = "mock-instant")]
fn handshake_started_after_a_long_sleep_completes() {
    let (mut a, mut b) = pair(|_| None);
    let mut buf = vec![0u8; 2048];
    advance(Duration::from_secs(154));
    let init = network(a.encapsulate(&ipv4(40, 40), &mut buf));
    advance(Duration::from_millis(250));
    assert!(matches!(a.update_timers(&mut buf), TunnResult::Done));

    let resp = network(b.decapsulate(None, &init, &mut buf));
    let keepalive = network(a.decapsulate(None, &resp, &mut buf));
    assert!(matches!(
        b.decapsulate(None, &keepalive, &mut buf),
        TunnResult::Done
    ));
    let queued = network(a.decapsulate(None, &[], &mut buf));
    assert!(matches!(
        b.decapsulate(None, &queued, &mut buf),
        TunnResult::WriteToTunnelV4(..)
    ));
}

/// The same for the side that answers: its new session was as old as the last timer call, and
/// the next one dropped it.
#[test]
#[cfg(feature = "mock-instant")]
fn session_accepted_after_a_long_sleep_survives() {
    let (mut a, mut b) = pair(|_| None);
    let mut buf = vec![0u8; 2048];
    for sleep in [200, 600] {
        advance(Duration::from_secs(sleep));
        a.update_timers(&mut buf);
        handshake(&mut a, &mut b);
        advance(Duration::from_millis(250));
        assert!(matches!(b.update_timers(&mut buf), TunnResult::Done));
        assert!(carries(&mut a, &mut b));
        assert!(carries(&mut b, &mut a));
    }
}

/// Same, with an attempt already in flight when it fell asleep: the packet was queued behind it
/// and thrown away with it.
#[test]
#[cfg(feature = "mock-instant")]
fn packet_after_sleeping_in_the_middle_of_a_handshake_starts_another() {
    let (mut a, _) = pair(|_| None);
    let mut buf = vec![0u8; 2048];
    let _lost = network(a.format_handshake_initiation(&mut buf, false));
    advance(Duration::from_secs(114));
    let out = network(a.encapsulate(&ipv4(40, 40), &mut buf));
    assert!(matches!(
        Tunn::parse_incoming_packet(&out),
        Ok(Packet::HandshakeInit(_))
    ));
    advance(Duration::from_millis(250));
    assert!(matches!(a.update_timers(&mut buf), TunnResult::Done));
    assert!(!a.is_expired());
}

/// Delivers a datagram and everything that comes out of it, as an application does. Returns the
/// answers.
fn deliver(to: &mut Tunn, msg: &[u8], got: &mut usize) -> Vec<Vec<u8>> {
    let mut buf = vec![0u8; 2048];
    let mut input = msg;
    let mut answers = Vec::new();
    loop {
        match to.decapsulate(None, input, &mut buf) {
            TunnResult::WriteToNetwork(p) => answers.push(p.to_vec()),
            TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {
                *got += 1;
                return answers;
            }
            _ => return answers,
        }
        input = &[];
    }
}

/// Both sides have something to send and start a handshake at the same time. Each used to drop
/// its own when the other's arrived, so neither answer was any good.
#[test]
fn simultaneous_handshakes_complete_without_a_retry() {
    let (mut a, mut b) = pair(|_| None);
    let mut buf = vec![0u8; 2048];
    let mut got = [0, 0];
    let mut to_b = vec![network(a.encapsulate(&ipv4(40, 40), &mut buf))];
    let mut to_a = vec![network(b.encapsulate(&ipv4(40, 40), &mut buf))];
    for _ in 0..6 {
        let (b_in, a_in) = (std::mem::take(&mut to_b), std::mem::take(&mut to_a));
        for m in b_in {
            to_a.extend(deliver(&mut b, &m, &mut got[1]));
        }
        for m in a_in {
            to_b.extend(deliver(&mut a, &m, &mut got[0]));
        }
    }
    assert_eq!(got, [1, 1]);
}

/// A handshake flood gets cookies back, but nothing else: the packets waiting for a session, or
/// a handshake to start it, would go to the address of the attacker.
#[test]
fn flood_does_not_pull_anything_out_of_the_queue() {
    let (mut a, mut b) = pair(|key| Some(Arc::new(RateLimiter::new(key, 0))));
    let mut buf = vec![0u8; 2048];
    b.queue_packet(&ipv4(40, 40));
    let init = network(a.format_handshake_initiation(&mut buf, false));
    let from = Some(IpAddr::from([198, 51, 100, 7]));
    let cookie = network(b.decapsulate(from, &init, &mut buf));
    assert!(matches!(
        Tunn::parse_incoming_packet(&cookie),
        Ok(Packet::PacketCookieReply(_))
    ));
    assert!(matches!(
        b.decapsulate(None, &[], &mut buf),
        TunnResult::Done
    ));
}

/// An answer held back (by the network, or by us being asleep) until the peer's session is old
/// or gone. Accepting it left us sending on a session nobody could read.
#[test]
#[cfg(feature = "mock-instant")]
fn very_late_handshake_response_is_refused() {
    for (delay, accepted) in [(9, true), (16, false), (215, false)] {
        let (mut a, mut b) = pair(|_| None);
        let mut buf = vec![0u8; 2048];
        let init = network(a.format_handshake_initiation(&mut buf, false));
        let resp = network(b.decapsulate(None, &init, &mut buf));
        advance(Duration::from_secs(delay));
        let result = a.decapsulate(None, &resp, &mut buf);
        assert_eq!(
            matches!(result, TunnResult::WriteToNetwork(_)),
            accepted,
            "{delay} s"
        );
    }
}
