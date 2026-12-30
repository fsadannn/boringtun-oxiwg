// Copyright (c) 2026 OxiWG contributors.
// SPDX-License-Identifier: BSD-3-Clause

//! Fork addition: hand out sessions so data packets can be encrypted and decrypted on many
//! threads, and feed the results back into the tunnel's timers once per batch.
//!
//! Handshakes, cookies, timers and the queue of packets waiting for a session still go through
//! `Tunn` (`&mut self`). Only the per-packet AEAD work moves out:
//!
//! - send: `sending_session()`, then `Session::seal` per packet on any thread, then
//!   `note_sent` once per batch. If there is no session or `seal` returns `None`, send the
//!   packet with `Tunn::encapsulate` instead.
//! - receive: `Tunn::parse_incoming_packet`; data packets go to `receiving_session(idx)` and
//!   `Session::open`, then `note_received` once per batch; everything else (and data packets
//!   with no session) goes to `Tunn::decapsulate`.
//!
//! Get the session again for each batch instead of keeping it: the tunnel replaces it after
//! every handshake.

use std::sync::Arc;

use super::session::{Session, REKEY_AFTER_MESSAGES};
use super::timers::TimerName;
use super::{Tunn, N_SESSIONS};

impl Tunn {
    /// The session to encrypt outgoing data with, if there is a usable one.
    ///
    /// Returns `None` when there is no session yet, when it is too old, or when it has sent
    /// REKEY_AFTER_MESSAGES packets. Send with `encapsulate` then: it keeps using a session
    /// until REJECT_AFTER_MESSAGES, or queues the packet and starts a handshake.
    pub fn sending_session(&self) -> Option<Arc<Session>> {
        self.sessions[self.current % N_SESSIONS]
            .as_ref()
            .filter(|s| !s.is_expired() && s.sending_counter() < REKEY_AFTER_MESSAGES)
            .cloned()
    }

    /// The session a data packet with this `receiver_idx` belongs to, if we still have it.
    pub fn receiving_session(&self, receiver_idx: u32) -> Option<Arc<Session>> {
        self.sessions[receiver_idx as usize % N_SESSIONS]
            .as_ref()
            .filter(|s| s.index() == receiver_idx)
            .cloned()
    }

    /// Records a batch of packets sent with `Session::seal`.
    ///
    /// `data_bytes` is the total length of the IP packets in the batch (0 if it held only
    /// keepalives). Call it only if at least one packet was sealed.
    pub fn note_sent(&mut self, data_bytes: usize) {
        self.timer_tick(TimerName::TimeLastPacketSent);
        if data_bytes > 0 {
            self.timer_tick(TimerName::TimeLastDataPacketSent);
        }
        self.tx_bytes += data_bytes;
    }

    /// Records a batch of packets opened with `Session::open` on the session with index
    /// `session_index` (`Session::index`).
    ///
    /// `data_bytes` is the total length of the IP packets returned (0 if the batch held only
    /// keepalives). Call it only if at least one packet was opened successfully.
    pub fn note_received(&mut self, session_index: u32, data_bytes: usize) {
        // The session may have expired or been replaced while its packets were being decrypted;
        // its place in the ring is then empty or belongs to another one.
        if self.receiving_session(session_index).is_some() {
            self.set_current_session(session_index as usize);
        }
        self.timer_tick(TimerName::TimeLastPacketReceived);
        if data_bytes > 0 {
            self.timer_tick(TimerName::TimeLastDataPacketReceived);
        }
        self.rx_bytes += data_bytes;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::{Packet, TunnResult};
    use crate::x25519::{PublicKey, StaticSecret};

    fn network(result: TunnResult) -> Vec<u8> {
        match result {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected a packet for the network, got {other:?}"),
        }
    }

    /// Two tunnels with a completed handshake (`a` is the initiator).
    fn handshaked_pair() -> (Tunn, Tunn) {
        let (ka, kb) = (StaticSecret::random(), StaticSecret::random());
        let (pa, pb) = (PublicKey::from(&ka), PublicKey::from(&kb));
        let mut a = Tunn::new(ka, pb, None, None, 1, None);
        let mut b = Tunn::new(kb, pa, None, None, 2, None);
        let mut buf = vec![0u8; 2048];
        let init = network(a.format_handshake_initiation(&mut buf, false));
        let resp = network(b.decapsulate(None, &init, &mut buf));
        let keepalive = network(a.decapsulate(None, &resp, &mut buf));
        assert!(matches!(
            b.decapsulate(None, &keepalive, &mut buf),
            TunnResult::Done
        ));
        (a, b)
    }

    fn ipv4_packet(id: u16) -> Vec<u8> {
        let header = etherparse::PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64).udp(id, 9);
        let payload = id.to_be_bytes();
        let mut packet = Vec::with_capacity(header.size(payload.len()));
        header.write(&mut packet, &payload).unwrap();
        packet
    }

    #[test]
    fn no_sessions_before_the_handshake() {
        let k = StaticSecret::random();
        let peer = PublicKey::from(&StaticSecret::random());
        let t = Tunn::new(k, peer, None, None, 1, None);
        assert!(t.sending_session().is_none());
        assert!(t.receiving_session(1 << 8).is_none());
    }

    #[test]
    fn seal_and_open_on_many_threads() {
        const THREADS: u16 = 4;
        const PER_THREAD: u16 = 200;
        let (mut a, mut b) = handshaked_pair();

        let send = a.sending_session().expect("initiator has a session");
        let sealed: Vec<(Vec<u8>, usize)> = std::thread::scope(|s| {
            let workers: Vec<_> = (0..THREADS)
                .map(|t| {
                    let send = Arc::clone(&send);
                    s.spawn(move || {
                        let mut out = Vec::new();
                        for i in 0..PER_THREAD {
                            let ip = ipv4_packet(t * PER_THREAD + i);
                            let mut dst = vec![0u8; ip.len() + 32];
                            let msg = send.seal(&ip, &mut dst).expect("fresh session");
                            out.push((msg.to_vec(), ip.len()));
                        }
                        out
                    })
                })
                .collect();
            workers
                .into_iter()
                .flat_map(|w| w.join().unwrap())
                .collect()
        });
        let sent_bytes: usize = sealed.iter().map(|(_, n)| n).sum();
        a.note_sent(sent_bytes);

        // Decrypt on several threads too, in a different order than they were sealed.
        let opened: Vec<(u32, usize)> = std::thread::scope(|s| {
            let b = &b;
            let workers: Vec<_> = sealed
                .chunks(sealed.len() / THREADS as usize)
                .rev()
                .map(|chunk| {
                    s.spawn(move || {
                        let mut out = Vec::new();
                        for (msg, _) in chunk {
                            let Ok(Packet::PacketData(data)) = Tunn::parse_incoming_packet(msg)
                            else {
                                panic!("not a data packet");
                            };
                            let recv = b
                                .receiving_session(data.receiver_idx)
                                .expect("responder has the session");
                            let mut dst = vec![0u8; msg.len()];
                            match recv.open(data, &mut dst) {
                                TunnResult::WriteToTunnelV4(p, src) => {
                                    assert_eq!(src, std::net::Ipv4Addr::new(10, 0, 0, 1));
                                    out.push((recv.index(), p.len()));
                                }
                                other => panic!("open failed: {other:?}"),
                            }
                        }
                        out
                    })
                })
                .collect();
            workers
                .into_iter()
                .flat_map(|w| w.join().unwrap())
                .collect()
        });
        assert_eq!(opened.len(), (THREADS * PER_THREAD) as usize);
        let received_bytes: usize = opened.iter().map(|(_, n)| n).sum();
        b.note_received(opened[0].0, received_bytes);

        let (_, tx, _, _, _) = a.stats();
        let (_, _, rx, _, _) = b.stats();
        assert_eq!(tx, sent_bytes);
        assert_eq!(rx, sent_bytes);

        // Every message is accepted once: a replay is refused.
        let Ok(Packet::PacketData(data)) = Tunn::parse_incoming_packet(&sealed[0].0) else {
            unreachable!()
        };
        let mut dst = vec![0u8; 2048];
        assert!(matches!(
            b.receiving_session(data.receiver_idx)
                .unwrap()
                .open(data, &mut dst),
            TunnResult::Err(_)
        ));
    }

    #[test]
    fn sealed_packets_interoperate_with_decapsulate() {
        let (mut a, mut b) = handshaked_pair();
        // The responder can send right away too.
        let ip = ipv4_packet(7);
        let mut dst = vec![0u8; 2048];
        let msg = b
            .sending_session()
            .unwrap()
            .seal(&ip, &mut dst)
            .unwrap()
            .to_vec();
        b.note_sent(ip.len());
        let mut out = vec![0u8; 2048];
        match a.decapsulate(None, &msg, &mut out) {
            TunnResult::WriteToTunnelV4(p, _) => assert_eq!(p, &ip[..]),
            other => panic!("decapsulate failed: {other:?}"),
        }
    }

    #[test]
    fn exhausted_session_is_not_handed_out() {
        let (a, _b) = handshaked_pair();
        let s = a.sending_session().unwrap();
        s.set_sending_counter(REKEY_AFTER_MESSAGES);
        assert!(a.sending_session().is_none());
    }
}
