//! Two tunnels over a hostile network: messages are lost, delayed, repeated, reordered,
//! corrupted and forged, while time passes, keys change and packets are sent. Checks that
//! - nothing panics;
//! - what comes out is exactly what the other side put in, at most once;
//! - afterwards, on a quiet network, the tunnel still works.
#![no_main]

use std::collections::HashMap;
use std::time::Duration;

use arbitrary::Arbitrary;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use libfuzzer_sys::fuzz_target;
use mock_instant::MockClock;

#[derive(Arbitrary, Debug)]
enum Op {
    /// Send an IP packet. `claimed` breaks its length field.
    Send {
        side: bool,
        len: u8,
        claimed: Option<u16>,
        seal: bool,
    },
    /// Deliver a captured message (it stays available to be delivered again).
    Deliver {
        index: u8,
        open: bool,
        flip: Option<(u16, u8)>,
        truncate: Option<u8>,
    },
    Raw {
        side: bool,
        kind: u8,
        bytes: Vec<u8>,
    },
    Time {
        millis: u16,
        seconds: u8,
    },
    Timers {
        side: bool,
    },
    Handshake {
        side: bool,
        force: bool,
    },
    Psk {
        key: Option<u8>,
    },
    Mtu {
        side: bool,
        mtu: Option<u16>,
    },
    /// Cookie reply forged with public data for a captured handshake message.
    Cookie {
        index: u8,
    },
}

struct World {
    tuns: [Tunn; 2],
    publics: [PublicKey; 2],
    /// (destination, message)
    wire: Vec<(usize, Vec<u8>)>,
    /// Payload id -> (sender, whole packet, times delivered)
    sent: HashMap<u32, (usize, Vec<u8>, u32)>,
    next_id: u32,
}

const FROM: Option<std::net::IpAddr> =
    Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)));

fn ip_packet(id: u32, len: usize, claimed: Option<u16>) -> Vec<u8> {
    let len = len.max(24);
    let mut p = vec![0xAB; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&claimed.unwrap_or(len as u16).to_be_bytes());
    p[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
    p[20..24].copy_from_slice(&id.to_be_bytes());
    p
}

impl World {
    fn new() -> Self {
        let keys = [StaticSecret::from([1; 32]), StaticSecret::from([2; 32])];
        let publics = [PublicKey::from(&keys[0]), PublicKey::from(&keys[1])];
        let [k0, k1] = keys;
        World {
            tuns: [
                Tunn::new(k0, publics[1], None, Some(25), 1, None),
                Tunn::new(k1, publics[0], None, None, 2, None),
            ],
            publics,
            wire: Vec::new(),
            sent: HashMap::new(),
            next_id: 0,
        }
    }

    fn capture(&mut self, to: usize, msg: Vec<u8>) {
        if self.wire.len() < 256 {
            self.wire.push((to, msg));
        }
    }

    fn send(&mut self, side: usize, len: usize, claimed: Option<u16>, seal: bool) {
        let id = self.next_id;
        self.next_id += 1;
        let ip = ip_packet(id, len, claimed);
        self.sent.insert(id, (side, ip.clone(), 0));
        let mut dst = vec![0; 2048];
        let out = match self.tuns[side].sending_session().filter(|_| seal) {
            Some(s) => {
                let out = s.seal(&ip, &mut dst).map(|m| m.to_vec());
                self.tuns[side].note_sent(ip.len());
                out
            }
            None => match self.tuns[side].encapsulate(&ip, &mut dst) {
                TunnResult::WriteToNetwork(m) => Some(m.to_vec()),
                TunnResult::Done => None,
                other => panic!("encapsulate: {other:?}"),
            },
        };
        if let Some(m) = out {
            self.capture(1 - side, m);
        }
    }

    fn arrived(&mut self, side: usize, packet: &[u8]) {
        assert!(packet.len() >= 20, "short packet delivered");
        let Some(id) = packet.get(20..24) else { return };
        let id = u32::from_be_bytes(id.try_into().unwrap());
        let (from, original, times) = self.sent.get_mut(&id).expect("packet from nowhere");
        assert_eq!(*from, 1 - side, "reflected packet accepted");
        // A false length in the header may cut it short or let some padding in, no more.
        let n = packet.len().min(original.len());
        assert_eq!(packet[..n], original[..n]);
        assert!(packet[n..].iter().all(|b| *b == 0));
        *times += 1;
        assert_eq!(*times, 1, "replayed packet accepted");
    }

    fn deliver(&mut self, to: usize, msg: &[u8], open: bool) {
        let mut dst = vec![0; 65536];
        if open {
            if let Ok(Packet::PacketData(p)) = Tunn::parse_incoming_packet(msg) {
                let idx = p.receiver_idx;
                if let Some(s) = self.tuns[to].receiving_session(idx) {
                    match s.open(p, &mut dst) {
                        TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                            let p = p.to_vec();
                            self.arrived(to, &p);
                            self.tuns[to].note_received(idx, p.len());
                        }
                        TunnResult::Done => self.tuns[to].note_received(idx, 0),
                        TunnResult::Err(_) => {}
                        TunnResult::WriteToNetwork(_) => unreachable!(),
                    }
                    return;
                }
            }
        }
        let mut input = msg;
        let before = self.tuns[to].authentic_messages();
        for _ in 0..600 {
            let result = self.tuns[to].decapsulate(FROM, input, &mut dst);
            let authentic = self.tuns[to].authentic_messages() - before;
            assert!(authentic <= 1, "one message counted more than once");
            if authentic == 1 {
                assert_eq!(self.tuns[to].unanswered_since(), None);
            }
            match result {
                TunnResult::WriteToNetwork(m) => {
                    let m = m.to_vec();
                    self.capture(1 - to, m);
                    input = &[];
                }
                TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                    assert_eq!(authentic, 1, "delivered without authentication");
                    let p = p.to_vec();
                    return self.arrived(to, &p);
                }
                TunnResult::Done | TunnResult::Err(_) => return,
            }
        }
        panic!("decapsulate never says it is done");
    }

    fn timers(&mut self, side: usize) {
        let mut dst = vec![0; 2048];
        if let TunnResult::WriteToNetwork(m) = self.tuns[side].update_timers(&mut dst) {
            let m = m.to_vec();
            self.capture(1 - side, m);
        }
    }

    /// A clean network again, with a packet each way every second. The first ones may be lost on
    /// a session that only one side has (noticing takes 15 s without an answer, and a new attempt
    /// up to 5 s more), but after 30 s everything has to arrive.
    fn must_recover(&mut self) {
        for t in self.tuns.iter_mut() {
            t.set_preshared_key(None);
        }
        self.wire.clear();
        let mut last = [0; 2];
        for second in 0..40 {
            for side in 0..2 {
                last[side] = self.next_id;
                self.send(side, 60, None, false);
            }
            for _ in 0..4 {
                self.flush();
                MockClock::advance(Duration::from_millis(250));
                for side in 0..2 {
                    self.timers(side);
                }
            }
            self.flush();
            if second >= 30 {
                for (side, id) in last.iter().enumerate() {
                    assert_eq!(self.sent[id].2, 1, "side {side} not back at {second} s");
                }
            }
        }
    }

    fn flush(&mut self) {
        for _ in 0..50 {
            let wire = std::mem::take(&mut self.wire);
            if wire.is_empty() {
                return;
            }
            for (to, m) in wire {
                self.deliver(to, &m, false);
            }
        }
        panic!("the tunnels never stop answering each other");
    }
}

fuzz_target!(|ops: Vec<Op>| {
    let mut w = World::new();
    for op in ops.into_iter().take(200) {
        match op {
            Op::Send {
                side,
                len,
                claimed,
                seal,
            } => w.send(side as usize, len as usize, claimed, seal),
            Op::Deliver {
                index,
                open,
                flip,
                truncate,
            } => {
                if w.wire.is_empty() {
                    continue;
                }
                // Mostly the latest messages; that is where the interesting state is.
                let i = w.wire.len() - 1 - index as usize % w.wire.len();
                let (to, mut m) = w.wire[i].clone();
                if let Some((at, bits)) = flip {
                    let at = at as usize % m.len();
                    m[at] ^= bits;
                }
                if let Some(cut) = truncate {
                    m.truncate(m.len().saturating_sub(cut as usize).max(1));
                }
                w.deliver(to, &m, open);
            }
            Op::Raw { side, kind, bytes } => {
                let mut m = vec![kind % 5, 0, 0, 0];
                m.extend(bytes);
                w.deliver(side as usize, &m, false);
            }
            Op::Time { millis, seconds } => {
                MockClock::advance(Duration::from_millis(millis as u64));
                MockClock::advance(Duration::from_secs(seconds as u64));
            }
            Op::Timers { side } => w.timers(side as usize),
            Op::Handshake { side, force } => {
                let side = side as usize;
                let mut dst = vec![0; 2048];
                if let TunnResult::WriteToNetwork(m) =
                    w.tuns[side].format_handshake_initiation(&mut dst, force)
                {
                    let m = m.to_vec();
                    w.capture(1 - side, m);
                }
            }
            Op::Psk { key } => {
                for t in w.tuns.iter_mut() {
                    t.set_preshared_key(key.map(|k| [k; 32]));
                }
            }
            Op::Mtu { side, mtu } => w.tuns[side as usize].set_mtu(mtu),
            Op::Cookie { index } => {
                if w.wire.is_empty() {
                    continue;
                }
                let i = w.wire.len() - 1 - index as usize % w.wire.len();
                let (to, m) = w.wire[i].clone();
                let mut dst = vec![0; 64];
                let forger = RateLimiter::new(&w.publics[to], 0);
                if let Err(TunnResult::WriteToNetwork(c)) = forger.verify_packet(FROM, &m, &mut dst)
                {
                    let c = c.to_vec();
                    let before = w.tuns[1 - to].authentic_messages();
                    w.deliver(1 - to, &c, false);
                    assert_eq!(w.tuns[1 - to].authentic_messages(), before);
                }
            }
        }
    }
    w.must_recover();
});
