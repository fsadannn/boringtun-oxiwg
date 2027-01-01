// Copyright (c) 2026 OxiWG contributors.
// SPDX-License-Identifier: BSD-3-Clause

//! Fork addition: what the owner of a tunnel needs to know about its peer, so that it doesn't
//! have to guess it from the messages going by.

use std::time::Instant;

use super::Tunn;

impl Tunn {
    /// How many times something arrived that only the peer could have sent: a handshake message or
    /// data, keepalives included, that passed authentication and is not a replay.
    ///
    /// Compare it before and after [`Tunn::decapsulate`] or [`Tunn::handle_verified_packet`]: only
    /// if it changed may the message's source become the peer's new endpoint. Cookie replies don't
    /// count, because anyone who sees a handshake message can forge one. Data whose content is not
    /// a valid IP packet does count: it is an error, but the peer sent it. A batch recorded with
    /// [`Tunn::note_received`] counts once.
    pub fn authentic_messages(&self) -> u64 {
        self.timers.authentic_messages
    }

    /// When the first handshake initiation was sent since the peer last proved to be there (see
    /// [`Tunn::authentic_messages`]), or `None` if it owes no answer. Retries don't move it, nor
    /// does giving up.
    ///
    /// This is the standard clock on purpose, not the one of the protocol's timers, which on Linux
    /// and Android also counts the time the system is asleep. The peer had no chance to answer
    /// during that time, so it must not count as waiting.
    pub fn unanswered_since(&self) -> Option<Instant> {
        self.timers.unanswered_since
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::rate_limiter::RateLimiter;
    use crate::noise::{Packet, TunnResult, WireGuardError};
    use crate::x25519::{PublicKey, StaticSecret};
    use std::net::IpAddr;
    use std::time::Duration;

    fn network(result: TunnResult) -> Vec<u8> {
        match result {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected a packet for the network, got {other:?}"),
        }
    }

    fn advance(time: Duration) {
        #[cfg(feature = "mock-instant")]
        mock_instant::MockClock::advance(time);
        #[cfg(not(feature = "mock-instant"))]
        std::thread::sleep(time);
    }

    fn pair() -> (Tunn, Tunn) {
        let (a, b, _) = pair_and_key();
        (a, b)
    }

    /// Also gives the second one's public key.
    fn pair_and_key() -> (Tunn, Tunn, PublicKey) {
        let (ka, kb) = (StaticSecret::random(), StaticSecret::random());
        let (pa, pb) = (PublicKey::from(&ka), PublicKey::from(&kb));
        (
            Tunn::new(ka, pb, None, None, 1, None),
            Tunn::new(kb, pa, None, None, 2, None),
            pb,
        )
    }

    fn initiation(t: &mut Tunn) -> Vec<u8> {
        advance(Duration::from_millis(20)); // past the rounding of handshake timestamps
        network(t.format_handshake_initiation(&mut [0; 2048], true))
    }

    fn connected() -> (Tunn, Tunn) {
        let (mut a, mut b) = pair();
        let mut buf = [0; 2048];
        let init = initiation(&mut a);
        let resp = network(b.decapsulate(None, &init, &mut buf));
        let keepalive = network(a.decapsulate(None, &resp, &mut buf));
        b.decapsulate(None, &keepalive, &mut buf);
        (a, b)
    }

    fn ipv4(total_len: u8) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[3] = total_len;
        packet
    }

    /// Whether `t` counts `msg` as coming from its peer.
    fn counts(t: &mut Tunn, msg: &[u8]) -> bool {
        let before = t.authentic_messages();
        t.decapsulate(None, msg, &mut [0; 2048]);
        let more = t.authentic_messages() - before;
        assert!(more <= 1);
        more == 1
    }

    #[test]
    fn handshake_messages_count_once() {
        let (mut a, mut b, b_public) = pair_and_key();
        let mut buf = [0; 2048];
        let init = initiation(&mut a);
        let resp = network(b.decapsulate(None, &init, &mut buf));
        assert_eq!(b.authentic_messages(), 1);
        assert!(!counts(&mut b, &init), "replayed initiation");

        // A well-formed initiation to `b`, from someone who is not its peer.
        let mut stranger = Tunn::new(StaticSecret::random(), b_public, None, None, 3, None);
        let forged = initiation(&mut stranger);
        assert!(!counts(&mut b, &forged));

        let keepalive = network(a.decapsulate(None, &resp, &mut buf));
        assert_eq!(a.authentic_messages(), 1);
        assert!(!counts(&mut a, &resp), "replayed response");
        assert!(counts(&mut b, &keepalive));
        assert!(!counts(&mut b, &keepalive), "replayed keepalive");
    }

    #[test]
    fn only_data_that_decrypts_counts() {
        let (mut a, mut b) = connected();
        let mut buf = [0; 2048];
        let msg = network(a.encapsulate(&ipv4(40), &mut buf));
        let mut altered = msg.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(!counts(&mut b, &altered));
        assert!(counts(&mut b, &msg));
        assert!(!counts(&mut b, &msg), "replay");

        // Not an IP packet, but the peer did send it.
        let msg = network(a.encapsulate(&ipv4(1), &mut buf));
        let before = b.authentic_messages();
        assert!(matches!(
            b.decapsulate(None, &msg, &mut buf),
            TunnResult::Err(WireGuardError::InvalidPacket)
        ));
        assert_eq!(b.authentic_messages(), before + 1);
    }

    #[test]
    fn unanswered_from_the_first_initiation_until_the_answer() {
        let (mut a, mut b, b_public) = pair_and_key();
        let mut buf = [0; 2048];
        assert_eq!(a.unanswered_since(), None);
        let before = Instant::now();
        initiation(&mut a);
        let since = a.unanswered_since().expect("waiting for an answer");
        assert!(since >= before && since <= Instant::now());
        let init = initiation(&mut a);
        assert_eq!(a.unanswered_since(), Some(since), "a retry moved it");

        // A forged cookie reply is no answer.
        let forger = RateLimiter::new(&b_public, 0);
        let mut reply = [0; 64];
        let from = Some(IpAddr::from([198, 51, 100, 7]));
        let Err(TunnResult::WriteToNetwork(reply)) = forger.verify_packet(from, &init, &mut reply)
        else {
            panic!("expected a cookie reply");
        };
        assert!(matches!(
            Tunn::parse_incoming_packet(reply),
            Ok(Packet::PacketCookieReply(_))
        ));
        assert!(matches!(
            a.decapsulate(None, reply, &mut buf),
            TunnResult::Done
        ));
        assert_eq!(a.authentic_messages(), 0);
        assert_eq!(a.unanswered_since(), Some(since));

        let resp = network(b.decapsulate(None, &init, &mut buf));
        assert_eq!(b.unanswered_since(), None, "the responder asked nothing");
        a.decapsulate(None, &resp, &mut buf);
        assert_eq!(a.unanswered_since(), None);
    }

    /// Batches decrypted on other threads say the same as `decapsulate`.
    #[test]
    fn a_batch_from_other_threads_is_an_answer() {
        let (mut a, b) = connected();
        initiation(&mut a);
        assert!(a.unanswered_since().is_some());
        let before = a.authentic_messages();
        let msg = {
            let mut dst = [0; 2048];
            let session = b.sending_session().unwrap();
            session.seal(&ipv4(40), &mut dst).unwrap().to_vec()
        };
        let Ok(Packet::PacketData(data)) = Tunn::parse_incoming_packet(&msg) else {
            panic!("not data");
        };
        let session = a.receiving_session(data.receiver_idx).unwrap();
        assert!(matches!(
            session.open(data, &mut [0; 2048]),
            TunnResult::WriteToTunnelV4(..)
        ));
        a.note_received(session.index(), 40);
        assert_eq!(a.authentic_messages(), before + 1);
        assert_eq!(a.unanswered_since(), None);
    }

    /// Time that only the protocol's clock sees (the system was asleep) is not waiting, and neither
    /// giving up nor starting again makes the wait look shorter.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn sleeping_is_not_waiting_and_giving_up_is_not_an_answer() {
        let (mut a, _) = pair();
        let mut buf = [0; 2048];
        initiation(&mut a);
        let since = a.unanswered_since().unwrap();
        advance(Duration::from_secs(600));
        assert!(since.elapsed() < Duration::from_secs(60));
        assert!(matches!(
            a.update_timers(&mut buf),
            TunnResult::Err(WireGuardError::ConnectionExpired)
        ));
        assert_eq!(a.unanswered_since(), Some(since));
        initiation(&mut a);
        assert_eq!(a.unanswered_since(), Some(since));
    }
}
