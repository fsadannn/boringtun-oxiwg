// Copyright (c) 2026 OxiWG contributors.
// SPDX-License-Identifier: BSD-3-Clause

//! Fork addition: when the tunnel speaks on its own (whitepaper sections 6.2 and 6.5), seen from
//! the network. Mocked time only.

use std::time::Duration;

use super::*;
use crate::x25519::{PublicKey, StaticSecret};

const TICK: Duration = Duration::from_millis(250);
/// How late something may be with timers running every `TICK`
const SLACK: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Initiation,
    Response,
    Keepalive,
    Data,
}
use Kind::*;

fn kind(msg: &[u8]) -> Kind {
    match Tunn::parse_incoming_packet(msg).unwrap() {
        Packet::HandshakeInit(_) => Initiation,
        Packet::HandshakeResponse(_) => Response,
        Packet::PacketData(_) if msg.len() == DATA_OVERHEAD_SZ => Keepalive,
        Packet::PacketData(_) => Data,
        other => panic!("unexpected message {other:?}"),
    }
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn sleep(time: Duration) {
    mock_instant::MockClock::advance(time);
}

fn ipv4() -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x45;
    packet[3] = 40;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    packet
}

/// Two tunnels and the network between them. Everything sent is logged as (when, who, what).
struct World {
    tuns: [Tunn; 2],
    now: Duration,
    log: Vec<(Duration, usize, Kind)>,
    /// Messages to side 0 and side 1 arrive
    up: [bool; 2],
}

const A: usize = 0;
const B: usize = 1;

impl World {
    /// `A` has just started and finished a handshake.
    fn new(keepalives: [Option<u16>; 2]) -> World {
        let (ka, kb) = (StaticSecret::random(), StaticSecret::random());
        let (pa, pb) = (PublicKey::from(&ka), PublicKey::from(&kb));
        let mut w = World {
            tuns: [
                Tunn::new(ka, pb, None, keepalives[0], 1, None),
                Tunn::new(kb, pa, None, keepalives[1], 2, None),
            ],
            now: Duration::ZERO,
            log: Vec::new(),
            up: [true; 2],
        };
        let mut buf = vec![0u8; 2048];
        let init = w.tuns[A].format_handshake_initiation(&mut buf, false);
        let TunnResult::WriteToNetwork(init) = init else {
            panic!("{init:?}");
        };
        let init = init.to_vec();
        w.transmit(A, init);
        assert_eq!(
            w.take_log(),
            [(A, Initiation), (B, Response), (A, Keepalive)]
        );
        w
    }

    /// What was sent since the last call, without the times.
    fn take_log(&mut self) -> Vec<(usize, Kind)> {
        self.log
            .drain(..)
            .map(|(_, who, what)| (who, what))
            .collect()
    }

    fn sleep(&mut self, time: Duration) {
        sleep(time);
        self.now += time;
    }

    /// `from` sends `msg`; it is delivered along with everything it causes.
    fn transmit(&mut self, from: usize, msg: Vec<u8>) {
        let mut buf = vec![0u8; 2048];
        let mut wire = vec![(from, msg)];
        while let Some((from, msg)) = wire.pop() {
            self.log.push((self.now, from, kind(&msg)));
            let to = 1 - from;
            if !self.up[to] {
                continue;
            }
            let mut input = &msg[..];
            while let TunnResult::WriteToNetwork(out) =
                self.tuns[to].decapsulate(None, input, &mut buf)
            {
                wire.push((to, out.to_vec()));
                input = &[];
            }
        }
    }

    fn send_data(&mut self, from: usize) {
        let mut buf = vec![0u8; 2048];
        if let TunnResult::WriteToNetwork(msg) = self.tuns[from].encapsulate(&ipv4(), &mut buf) {
            let msg = msg.to_vec();
            self.transmit(from, msg);
        }
    }

    fn timers(&mut self, side: usize) {
        let mut buf = vec![0u8; 2048];
        if let TunnResult::WriteToNetwork(msg) = self.tuns[side].update_timers(&mut buf) {
            let msg = msg.to_vec();
            self.transmit(side, msg);
        }
    }

    /// Lets time pass, with timers running on both sides.
    fn run(&mut self, time: Duration) {
        let end = self.now + time;
        while self.now < end {
            self.sleep(TICK);
            self.timers(A);
            self.timers(B);
        }
    }

    /// Runs until something is sent, and returns how long it took, who and what it was.
    fn next(&mut self, limit: Duration) -> Option<(Duration, usize, Kind)> {
        assert!(self.log.is_empty(), "{:?}", self.log);
        let start = self.now;
        while self.log.is_empty() {
            if self.now - start > limit {
                return None;
            }
            self.run(TICK);
        }
        let (when, who, what) = self.log[0];
        self.log.clear();
        Some((when - start, who, what))
    }
}

fn assert_next(w: &mut World, after: Duration, who: usize, what: Kind) {
    let (waited, real_who, real_what) = w.next(after + secs(60)).expect("nothing was sent");
    assert_eq!((real_who, real_what), (who, what), "after {waited:?}");
    assert!(
        (after..after + SLACK).contains(&waited),
        "{what:?} after {waited:?} instead of {after:?}"
    );
}

/// After a quiet minute, a packet nobody answers takes 15 s to start a handshake, not 0.
#[test]
fn no_answer_wait_starts_at_the_packet() {
    let mut w = World::new([None; 2]);
    w.run(secs(60));
    w.up = [false; 2];
    w.send_data(A);
    assert_eq!(w.take_log(), [(A, Data)]);
    assert_next(&mut w, secs(15), A, Initiation);
}

/// Sending more meanwhile doesn't push the handshake back.
#[test]
fn no_answer_wait_is_not_extended_by_more_data() {
    let mut w = World::new([None; 2]);
    w.run(secs(30));
    w.up = [false; 2];
    let start = w.now;
    while w.now - start < secs(14) {
        w.send_data(A);
        w.run(secs(1));
    }
    assert!(w.take_log().iter().all(|m| *m == (A, Data)));
    assert_next(&mut w, secs(1), A, Initiation);
}

/// Anything the peer sends ends the wait, and the next packet starts one of its own.
#[test]
fn any_answer_ends_the_no_answer_wait() {
    let mut w = World::new([None; 2]);
    w.run(secs(30));
    w.send_data(A);
    w.take_log();
    // Its passive keepalive is the answer
    assert_next(&mut w, secs(10), B, Keepalive);
    w.run(secs(4));
    assert_eq!(w.take_log(), []);
    w.up = [false; 2];
    w.send_data(A);
    w.take_log();
    assert_next(&mut w, secs(15), A, Initiation);
}

/// The wait starts one handshake. When that one is over, only new data can start another.
#[test]
fn no_answer_wait_fires_once() {
    let mut w = World::new([None; 2]);
    w.run(secs(20));
    // Nobody hears A, but A completes the handshake it starts.
    w.up = [true, false];
    w.send_data(A);
    w.take_log();
    w.run(secs(14));
    assert_eq!(w.take_log(), []);
    w.up = [true; 2];
    w.run(secs(2));
    assert_eq!(
        w.take_log(),
        [(A, Initiation), (B, Response), (A, Keepalive)]
    );
    w.run(secs(60));
    assert_eq!(w.take_log(), []);
}

/// Data received after a quiet minute is answered 10 s later, not at once, however much of it
/// there is, and only once.
#[test]
fn passive_keepalive_wait_starts_at_the_packet() {
    let mut w = World::new([None; 2]);
    w.run(secs(60));
    for _ in 0..9 {
        w.send_data(A);
        w.run(secs(1));
    }
    assert!(w.take_log().iter().all(|m| *m == (A, Data)));
    assert_next(&mut w, secs(1), B, Keepalive);
    w.run(secs(30));
    assert_eq!(w.take_log(), []);
}

/// Anything sent in the meantime makes the passive keepalive unnecessary.
#[test]
fn sending_ends_the_passive_keepalive_wait() {
    let mut w = World::new([None; 2]);
    w.run(secs(30));
    w.send_data(A);
    w.run(secs(5));
    w.send_data(B);
    assert_eq!(w.take_log(), [(A, Data), (B, Data)]);
    // Only A has something to answer now, and that is 5 s later than B would have.
    assert_next(&mut w, secs(10), A, Keepalive);
    w.run(secs(30));
    assert_eq!(w.take_log(), []);
}

/// A received keepalive needs no answer, or two idle tunnels would never stop.
#[test]
fn keepalives_are_not_answered() {
    let mut w = World::new([None, None]);
    w.run(secs(5));
    let mut buf = [0u8; 256];
    let TunnResult::WriteToNetwork(m) = w.tuns[A].encapsulate(&[], &mut buf) else {
        panic!("no session");
    };
    let m = m.to_vec();
    w.transmit(A, m);
    assert_eq!(w.take_log(), [(A, Keepalive)]);
    assert_eq!(w.next(secs(60)), None);
}

/// The device sleeps and the first thing that happens is a packet, before any timer call. The
/// waits it starts take their full time.
#[test]
fn waits_after_a_sleep_start_when_awake() {
    for asleep in [30, 100] {
        let mut w = World::new([None; 2]);
        w.sleep(secs(asleep));
        w.up = [true, false];
        w.send_data(A);
        assert_eq!(w.take_log(), [(A, Data)]);
        assert_next(&mut w, secs(15), A, Initiation);

        let mut w = World::new([None; 2]);
        w.sleep(secs(asleep));
        w.send_data(A);
        assert_eq!(w.take_log(), [(A, Data)]);
        assert_next(&mut w, secs(10), B, Keepalive);
    }
}

/// `note_sent` and `note_received` start and end the same waits, sleep included.
#[test]
fn batches_follow_the_same_rules() {
    let mut w = World::new([None; 2]);
    w.sleep(secs(60));
    w.tuns[A].note_sent(1000);
    w.run(secs(5));
    w.tuns[A].note_sent(1000); // doesn't extend it
    assert_next(&mut w, secs(10), A, Initiation);

    let mut w = World::new([None; 2]);
    w.sleep(secs(60));
    let index = w.tuns[B].sending_session().unwrap().index();
    w.tuns[B].note_received(index, 1000);
    w.run(secs(5));
    w.tuns[B].note_received(index, 1000);
    assert_next(&mut w, secs(5), B, Keepalive);

    // Keepalives start nothing, and end the other side's wait.
    w.tuns[B].note_sent(0);
    w.tuns[B].note_received(index, 0);
    assert_eq!(w.next(secs(40)), None);
    w.tuns[B].note_sent(1000);
    w.run(secs(5));
    w.tuns[B].note_received(index, 0);
    assert_eq!(w.next(secs(20)), None);
}

/// The persistent keepalive is 25 s after the last thing sent, whatever it was.
#[test]
fn persistent_keepalive_counts_from_the_last_packet_sent() {
    let mut w = World::new([Some(25), None]);
    // The keepalive that ended the handshake counts.
    assert_next(&mut w, secs(25), A, Keepalive);
    w.run(secs(20));
    w.send_data(A);
    w.send_data(B); // so that A has no reason to doubt that B is there
    w.take_log();
    // A's passive keepalive, for the data B sent
    assert_next(&mut w, secs(10), A, Keepalive);
    assert_next(&mut w, secs(25), A, Keepalive);

    // After a sleep too: the packet sent on waking up counts from when it was sent.
    w.sleep(secs(10));
    w.send_data(A);
    w.take_log();
    assert_next(&mut w, secs(10), B, Keepalive);
    assert_next(&mut w, secs(15), A, Keepalive);
}

/// Hearing from the peer doesn't postpone it.
#[test]
fn persistent_keepalive_ignores_what_is_received() {
    let mut w = World::new([Some(25), None]);
    let mut sent_by_a = Vec::new();
    while w.now < secs(101) {
        let mut buf = [0u8; 256];
        if let TunnResult::WriteToNetwork(m) = w.tuns[B].encapsulate(&[], &mut buf) {
            let m = m.to_vec();
            w.transmit(B, m);
        }
        w.run(secs(1));
        sent_by_a.extend(w.log.drain(..).filter(|m| m.1 == A));
    }
    let times: Vec<_> = sent_by_a.iter().map(|m| m.0.as_secs()).collect();
    assert_eq!(times, [25, 50, 75, 100]);
}

/// Data sent and received early in a session is no reason to renew it later.
#[test]
fn idle_tunnel_goes_quiet() {
    let mut w = World::new([None; 2]);
    w.run(secs(1));
    w.send_data(A);
    w.send_data(B);
    w.run(secs(20));
    w.take_log();
    w.run(secs(1200));
    assert_eq!(w.log, []);
}

/// Data sent when the session is 120 s old renews it; the initiator does it, not the responder.
#[test]
fn old_session_is_renewed_by_sending() {
    for (side, at, renewed) in [(A, 118, false), (A, 121, true), (B, 121, false)] {
        let mut w = World::new([None; 2]);
        w.run(secs(at));
        w.send_data(side);
        w.take_log();
        w.run(secs(1));
        let started = w.take_log().contains(&(A, Initiation));
        assert_eq!(started, renewed, "side {side} at {at} s");
    }
}

/// Data received when the session is 165 s old renews it.
#[test]
fn old_session_is_renewed_by_receiving() {
    for (at, renewed) in [(163, false), (166, true)] {
        let mut w = World::new([None; 2]);
        w.run(secs(at));
        w.send_data(B);
        w.take_log();
        w.run(secs(3));
        let started = w.take_log().contains(&(A, Initiation));
        assert_eq!(started, renewed, "at {at} s");
    }
}

/// The age of the session is the real one when the device was asleep.
#[test]
fn old_session_is_renewed_by_sending_after_a_sleep() {
    let mut w = World::new([None; 2]);
    w.sleep(secs(130));
    w.send_data(A);
    assert_eq!(w.take_log(), [(A, Data)]);
    w.run(TICK);
    assert_eq!(
        w.take_log(),
        [(A, Initiation), (B, Response), (A, Keepalive)]
    );
}

/// The keepalive that ends a handshake counts as sent, even if the answer took a while.
#[test]
fn persistent_keepalive_counts_from_the_end_of_the_handshake() {
    let mut w = World::new([Some(25), None]);
    w.run(secs(1)); // or B takes the next initiation for a replay of the first
    let mut buf = vec![0u8; 2048];
    let TunnResult::WriteToNetwork(init) = w.tuns[A].format_handshake_initiation(&mut buf, false)
    else {
        panic!("no initiation");
    };
    let init = init.to_vec();
    w.sleep(secs(3));
    w.transmit(A, init);
    assert_eq!(
        w.take_log(),
        [(A, Initiation), (B, Response), (A, Keepalive)]
    );
    assert_next(&mut w, secs(25), A, Keepalive);
}

/// A persistent keepalive renews the session once it is 120 s old, so an idle initiator always
/// has one.
#[test]
fn persistent_keepalive_keeps_a_session_alive() {
    let mut w = World::new([Some(25), None]);
    let mut started = Vec::new();
    while w.now < secs(1200) {
        w.run(TICK);
        assert!(w.tuns[A].sending_session().is_some(), "at {:?}", w.now);
        for (when, who, what) in w.log.drain(..) {
            match (who, what) {
                (A, Initiation) => started.push(when),
                (A, Keepalive) | (B, Response) => {}
                other => panic!("{other:?} at {when:?}"),
            }
        }
    }
    // Due at 25, 50, 75, 100 and 125 s, when the session is older than 120 s.
    assert!(started.len() >= 9, "{started:?}");
    let first = started[0];
    assert!((secs(125)..secs(125) + SLACK).contains(&first), "{first:?}");
}

/// The passive keepalive too, but only for the side that started the session.
#[test]
fn passive_keepalive_renews_an_old_session() {
    for (receiver, at, expected) in [
        (A, 105, Keepalive),
        (A, 115, Initiation),
        (B, 115, Keepalive),
    ] {
        let mut w = World::new([None; 2]);
        w.run(secs(at));
        w.send_data(1 - receiver);
        w.take_log();
        assert_next(&mut w, secs(10), receiver, expected);
    }
}

/// While nobody answers that handshake, the old session still carries data, up to its limit.
#[test]
fn old_session_works_while_it_is_being_renewed() {
    let mut w = World::new([Some(25), None]);
    w.run(secs(124));
    w.up = [false, true]; // B's answers are lost
    w.log.clear();
    assert_next(&mut w, secs(1), A, Initiation);
    while w.now < secs(179) {
        w.log.clear();
        w.send_data(A);
        assert_eq!(w.take_log(), [(A, Data)], "at {:?}", w.now);
        w.run(secs(1));
    }
    w.run(secs(2));
    w.log.clear();
    w.send_data(A);
    assert_eq!(w.take_log(), []); // queued
}
