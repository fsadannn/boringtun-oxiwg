// Copyright (c) 2026 OxiWG contributors.
// SPDX-License-Identifier: BSD-3-Clause

//! Fork addition: random identifiers for handshakes and sessions, and the table that says which
//! tunnel each one belongs to.
//!
//! An identifier is registered while a [`LocalIndex`] for it exists. The handshake that sent it
//! holds one, its session takes it over, and dropping the last copy releases it. So there is no
//! list of moments to release identifiers at, and none can be reused while something answers to
//! it, including a session that another thread still holds.

use std::collections::hash_map::{Entry, HashMap};
use std::sync::Arc;

use parking_lot::RwLock;

use super::Tunn;

/// The identifiers in use by one or more tunnels, and the tunnel each belongs to.
///
/// Identifiers are random (whitepaper 5.4.2), so they don't say which peer they are for. With
/// several tunnels on one socket, share a table among them with [`Tunn::with_index_table`] and
/// look up the `receiver_idx` of every incoming handshake response, cookie reply and data packet
/// with [`IndexTable::peer`].
///
/// Lookups only take a read lock, held for one hash map access, so they don't wait for each
/// other. Changes, a few per handshake, take a write lock for about as long.
#[derive(Default)]
pub struct IndexTable {
    /// Identifier -> peer number
    peers: RwLock<HashMap<u32, u32>>,
}

impl std::fmt::Debug for IndexTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexTable")
            .field("in_use", &self.peers.read().len())
            .finish()
    }
}

impl IndexTable {
    pub fn new() -> IndexTable {
        IndexTable::default()
    }

    /// The number (`index` in [`Tunn::new`]) of the peer that `id` belongs to, or `None` if no
    /// tunnel uses it.
    pub fn peer(&self, id: u32) -> Option<u32> {
        self.peers.read().get(&id).copied()
    }

    /// Registers a random identifier that nobody is using.
    pub(super) fn allocate(self: &Arc<Self>, peer: u32) -> Arc<LocalIndex> {
        self.allocate_from(peer, || getrandom::u32().expect("system RNG failed"))
    }

    fn allocate_from(
        self: &Arc<Self>,
        peer: u32,
        mut random: impl FnMut() -> u32,
    ) -> Arc<LocalIndex> {
        loop {
            // Before taking the lock: lookups don't have to wait for the system RNG.
            let id = random();
            if let Entry::Vacant(entry) = self.peers.write().entry(id) {
                entry.insert(peer);
                return Arc::new(LocalIndex {
                    id,
                    table: Arc::clone(self),
                });
            }
        }
    }
}

/// An identifier in use. It goes back to its table when dropped.
pub(super) struct LocalIndex {
    id: u32,
    table: Arc<IndexTable>,
}

impl LocalIndex {
    pub(super) fn id(&self) -> u32 {
        self.id
    }
}

impl std::fmt::Debug for LocalIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.id.fmt(f)
    }
}

impl Drop for LocalIndex {
    fn drop(&mut self) {
        self.table.peers.write().remove(&self.id);
    }
}

impl Tunn {
    /// Makes this tunnel take its identifiers from `table`, shared with others, instead of from
    /// a table of its own. Call it right after [`Tunn::new`].
    ///
    /// Identifiers already in use can't move: another tunnel may have the same ones in `table`,
    /// and packets would go to the wrong one. So if the tunnel already has sessions or a
    /// handshake in flight, they are dropped, and the next [`Tunn::update_timers`] starts a new
    /// handshake. Packets waiting for a session keep waiting. Their identifiers are released from
    /// the old table, except those of sessions that other threads still hold, which are released
    /// when they let go. Nothing happens if `table` is the one already in use.
    pub fn with_index_table(mut self, table: Arc<IndexTable>) -> Self {
        let Some(had_handshake) = self.handshake.set_index_table(table) else {
            return self;
        };
        let had_session = self.sessions.iter().any(Option::is_some);
        self.sessions = Default::default();
        if had_handshake || had_session {
            self.timers.handshake_due = true;
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::rate_limiter::RateLimiter;
    use crate::noise::{Packet, TunnResult, WireGuardError};
    use crate::x25519::{PublicKey, StaticSecret};
    use std::time::Duration;

    fn in_use(table: &IndexTable) -> usize {
        table.peers.read().len()
    }

    fn network(result: TunnResult) -> Vec<u8> {
        match result {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("expected a packet for the network, got {other:?}"),
        }
    }

    fn ipv4() -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[3] = 40;
        packet
    }

    fn sender(msg: &[u8]) -> u32 {
        u32::from_le_bytes(msg[4..8].try_into().unwrap())
    }

    /// Who an incoming message is for, from what it says and nothing else.
    fn receiver(msg: &[u8]) -> u32 {
        match Tunn::parse_incoming_packet(msg).unwrap() {
            Packet::HandshakeResponse(p) => p.receiver_idx,
            Packet::PacketCookieReply(p) => p.receiver_idx,
            Packet::PacketData(p) => p.receiver_idx,
            Packet::HandshakeInit(_) => panic!("initiations have no receiver"),
        }
    }

    /// Step past the rounding of handshake timestamps (2^24 ns).
    fn next_timestamp() {
        let time = Duration::from_millis(20);
        #[cfg(feature = "mock-instant")]
        mock_instant::MockClock::advance(time);
        #[cfg(not(feature = "mock-instant"))]
        std::thread::sleep(time);
    }

    /// Two tunnels, each with its table. They are peers 1 and 2, and don't limit handshakes.
    fn pair() -> ([Tunn; 2], [Arc<IndexTable>; 2]) {
        let (ka, kb) = (StaticSecret::random(), StaticSecret::random());
        let (pa, pb) = (PublicKey::from(&ka), PublicKey::from(&kb));
        let tables = [Arc::new(IndexTable::new()), Arc::new(IndexTable::new())];
        let limiter = |key| Some(Arc::new(RateLimiter::new(key, u64::MAX)));
        let a = Tunn::new(ka, pb, None, None, 1, limiter(&pa));
        let b = Tunn::new(kb, pa, None, None, 2, limiter(&pb));
        (
            [
                a.with_index_table(tables[0].clone()),
                b.with_index_table(tables[1].clone()),
            ],
            tables,
        )
    }

    fn initiation(t: &mut Tunn) -> Vec<u8> {
        let mut buf = vec![0u8; 2048];
        next_timestamp();
        network(t.format_handshake_initiation(&mut buf, true))
    }

    fn receive(t: &mut Tunn, msg: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 2048];
        network(t.decapsulate(None, msg, &mut buf))
    }

    /// A handshake from `a` to `b`. Returns the initiation and the response.
    fn handshake(a: &mut Tunn, b: &mut Tunn) -> [Vec<u8>; 2] {
        let init = initiation(a);
        let resp = receive(b, &init);
        let keepalive = receive(a, &resp);
        let mut buf = vec![0u8; 2048];
        assert!(matches!(
            b.decapsulate(None, &keepalive, &mut buf),
            TunnResult::Done
        ));
        [init, resp]
    }

    fn accepts(t: &mut Tunn, msg: &[u8]) -> bool {
        let mut buf = vec![0u8; 2048];
        matches!(
            t.decapsulate(None, msg, &mut buf),
            TunnResult::WriteToTunnelV4(..)
        )
    }

    fn data(t: &mut Tunn) -> Vec<u8> {
        let mut buf = vec![0u8; 2048];
        network(t.encapsulate(&ipv4(), &mut buf))
    }

    /// No bit of an identifier is fixed, or says anything about the peer or the one before.
    #[test]
    fn identifiers_are_random() {
        let ([mut a, mut b], _) = pair();
        let mut ids = [Vec::new(), Vec::new()];
        for _ in 0..40 {
            for (ids, msg) in ids.iter_mut().zip(handshake(&mut a, &mut b)) {
                ids.push(sender(&msg));
            }
        }
        for ids in ids {
            // The chance that a random bit never changes in 40 identifiers is 2^-39.
            let changes = |ids: &[u32]| ids.iter().fold(0, |bits, id| bits | (id ^ ids[0]));
            assert_eq!(changes(&ids), u32::MAX, "{ids:x?}");
            let steps: Vec<u32> = ids.windows(2).map(|w| w[1].wrapping_sub(w[0])).collect();
            assert_eq!(changes(&steps), u32::MAX, "{ids:x?}");
        }
    }

    #[test]
    fn identifiers_in_use_are_not_given_again() {
        let table = Arc::new(IndexTable::new());
        let mut random = [7, 7, 9, 7, 9, 0, 7].into_iter();
        let mut next = |peer| table.allocate_from(peer, || random.next().unwrap());
        let first = next(1);
        let second = next(2);
        let third = next(3);
        assert_eq!([first.id(), second.id(), third.id()], [7, 9, 0]);
        assert_eq!(
            [7, 9, 0].map(|id| table.peer(id)),
            [Some(1), Some(2), Some(3)]
        );
        let copy = first.clone();
        drop(first);
        assert_eq!(table.peer(7), Some(1));
        drop(copy);
        assert_eq!(table.peer(7), None);
        assert_eq!(next(4).id(), 7);
    }

    #[test]
    fn completed_handshake_uses_one_identifier_per_side() {
        let ([mut a, mut b], [ta, tb]) = pair();
        let [init, resp] = handshake(&mut a, &mut b);
        assert_eq!((in_use(&ta), in_use(&tb)), (1, 1));
        assert_eq!(ta.peer(sender(&init)), Some(1));
        assert_eq!(tb.peer(sender(&resp)), Some(2));
        assert_eq!(a.sending_session().unwrap().index(), sender(&init));
        assert_eq!(
            b.receiving_session(sender(&resp)).unwrap().index(),
            sender(&resp)
        );
        assert!(b.receiving_session(sender(&resp) ^ 1).is_none());
        drop((a, b));
        assert_eq!((in_use(&ta), in_use(&tb)), (0, 0));
    }

    /// Attempts that nobody answers, answers that are lost, and attempts that fail.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn no_leaks_after_thousands_of_handshakes() {
        // Sessions, plus the attempt in flight and the previous one
        const MOST: usize = crate::noise::N_SESSIONS + 2;
        let ([mut a, mut b], [ta, tb]) = pair();
        for i in 0..1500 {
            match i % 5 {
                0 => {
                    handshake(&mut a, &mut b);
                }
                1 => {
                    handshake(&mut b, &mut a);
                }
                2 => {
                    initiation(&mut a);
                }
                3 => {
                    let init = initiation(&mut a);
                    receive(&mut b, &init);
                }
                _ => {
                    b.set_preshared_key(Some([1; 32]));
                    let init = initiation(&mut a);
                    let resp = receive(&mut b, &init);
                    let mut buf = vec![0u8; 2048];
                    assert!(matches!(
                        a.decapsulate(None, &resp, &mut buf),
                        TunnResult::Err(WireGuardError::InvalidAeadTag)
                    ));
                    b.set_preshared_key(None);
                }
            }
            assert!(in_use(&ta) <= MOST && in_use(&tb) <= MOST);
        }
        for _ in 0..1000 {
            initiation(&mut a);
        }
        assert!(in_use(&ta) <= MOST);

        // Left alone, everything expires.
        let mut buf = vec![0u8; 2048];
        for _ in 0..700 {
            mock_instant::MockClock::advance(Duration::from_secs(1));
            a.update_timers(&mut buf);
            b.update_timers(&mut buf);
        }
        assert_eq!((in_use(&ta), in_use(&tb)), (0, 0));
    }

    /// Giving up on a handshake releases its identifiers, and so does its end: the attempt
    /// before the one that was answered can't be answered any more after 15 s.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn attempts_release_their_identifiers() {
        let sleep = |secs| mock_instant::MockClock::advance(Duration::from_secs(secs));
        let mut buf = vec![0u8; 2048];
        let ([mut a, mut b], [ta, _]) = pair();
        initiation(&mut a);
        sleep(6);
        handshake(&mut a, &mut b);
        assert_eq!(in_use(&ta), 2);
        sleep(8);
        a.update_timers(&mut buf);
        assert_eq!(in_use(&ta), 2);
        sleep(2);
        a.update_timers(&mut buf);
        assert_eq!(in_use(&ta), 1);

        let ([mut a, _], [ta, _]) = pair();
        initiation(&mut a);
        while !a.is_expired() {
            assert!((1..=2).contains(&in_use(&ta)));
            sleep(1);
            a.update_timers(&mut buf);
        }
        assert_eq!(in_use(&ta), 0);
    }

    /// A session that another thread still has keeps its identifier, even without its tunnel.
    #[test]
    fn held_sessions_keep_their_identifier() {
        let ([mut a, mut b], [ta, _]) = pair();
        handshake(&mut a, &mut b);
        let held = a.sending_session().unwrap();
        for _ in 0..crate::noise::N_SESSIONS {
            handshake(&mut a, &mut b);
        }
        assert!(a.receiving_session(held.index()).is_none());
        assert_eq!(ta.peer(held.index()), Some(1));
        drop(a);
        assert_eq!(in_use(&ta), 1);
        let id = held.index();
        drop(held);
        assert_eq!(ta.peer(id), None);
    }

    /// One side with many tunnels on a socket: every message finds its tunnel, also after
    /// new handshakes started by either side.
    #[test]
    fn shared_table_routes_everything() {
        const PEERS: usize = 12;
        let table = Arc::new(IndexTable::new());
        let hub_key = StaticSecret::random();
        let hub_public = PublicKey::from(&hub_key);
        let mut hub = Vec::new();
        let mut peers = Vec::new();
        for i in 0..PEERS {
            let key = StaticSecret::random();
            let public = PublicKey::from(&key);
            let number = 1000 * i as u32;
            hub.push(
                Tunn::new(hub_key.clone(), public, None, None, number, None)
                    .with_index_table(table.clone()),
            );
            peers.push(Tunn::new(key, hub_public, None, None, 5, None));
        }
        let route = |msg: &[u8]| table.peer(receiver(msg)).expect("no owner") as usize / 1000;

        for round in 0..4 {
            // All at once, so that they are in flight together.
            let mut to_hub = Vec::new();
            if round % 2 == 0 {
                let inits: Vec<_> = hub.iter_mut().map(initiation).collect();
                for (init, peer) in inits.iter().zip(&mut peers).rev() {
                    to_hub.push(receive(peer, init));
                }
                for (i, resp) in to_hub.iter().enumerate() {
                    assert_eq!(route(resp), PEERS - 1 - i);
                    let keepalive = receive(&mut hub[route(resp)], resp);
                    let mut buf = vec![0u8; 2048];
                    peers[route(resp)].decapsulate(None, &keepalive, &mut buf);
                }
            } else {
                for (tun, peer) in hub.iter_mut().zip(&mut peers) {
                    handshake(peer, tun);
                }
            }
            for (i, peer) in peers.iter_mut().enumerate() {
                let msg = data(peer);
                assert_eq!(route(&msg), i, "round {round}");
                assert!(accepts(&mut hub[i], &msg));
            }
        }

        let all: Vec<u32> = table.peers.read().keys().copied().collect();
        assert!(all.len() >= PEERS);
        let gone = hub.remove(3);
        drop(gone);
        assert!(all.iter().all(|id| table.peer(*id) != Some(3000)));
        assert!(all.iter().any(|id| table.peer(*id) == Some(4000)));
    }

    /// Cookie replies, for an initiation and for a response, find their tunnel.
    #[test]
    fn shared_table_routes_cookie_replies() {
        let table = Arc::new(IndexTable::new());
        let from = Some([192, 0, 2, 1].into());
        let mut tuns = Vec::new();
        for number in [10, 20] {
            let (key, peer_key) = (StaticSecret::random(), StaticSecret::random());
            let (public, peer_public) = (PublicKey::from(&key), PublicKey::from(&peer_key));
            let ours = Tunn::new(key, peer_public, None, None, number, None)
                .with_index_table(table.clone());
            let theirs = Tunn::new(peer_key, public, None, None, 1, None);
            tuns.push((ours, theirs, peer_public));
        }
        for responding in [false, true] {
            let mut replies = Vec::new();
            for (ours, theirs, peer_public) in &mut tuns {
                // A new one each time, or it would accept the cookie it gave before
                let limiter = RateLimiter::new(peer_public, 0);
                let msg = if responding {
                    let init = initiation(theirs);
                    receive(ours, &init)
                } else {
                    initiation(ours)
                };
                let mut buf = [0u8; 64];
                match limiter.verify_packet(from, &msg, &mut buf) {
                    Err(TunnResult::WriteToNetwork(reply)) => replies.push(reply.to_vec()),
                    other => panic!("expected a cookie reply, got {other:?}"),
                }
            }
            for ((ours, ..), (reply, number)) in tuns.iter_mut().zip(replies.iter().zip([10, 20])) {
                assert_eq!(table.peer(receiver(reply)), Some(number));
                let mut buf = vec![0u8; 2048];
                let result = ours.decapsulate(from, reply, &mut buf);
                assert!(matches!(result, TunnResult::Done), "{result:?}");
            }
        }
    }

    /// Joining a table late starts over: nothing stays behind and the tunnel comes back alone.
    #[test]
    fn joining_a_table_late_starts_over() {
        let ([mut a, mut b], [old, _]) = pair();
        let mut buf = vec![0u8; 2048];
        handshake(&mut a, &mut b);
        initiation(&mut a);
        let late = data(&mut b);
        let held = a.sending_session().unwrap();
        assert_eq!(in_use(&old), 2);

        // Another tunnel of the new table has the same identifier.
        let table = Arc::new(IndexTable::new());
        let other = table.allocate_from(77, || held.index());
        let mut a = a.with_index_table(table.clone());
        assert!(!accepts(&mut a, &late));
        assert_eq!(table.peer(held.index()), Some(77));
        assert_eq!(in_use(&table), 1);
        assert_eq!(in_use(&old), 1);
        drop(held);
        assert_eq!(in_use(&old), 0);
        assert_eq!(table.peer(other.id()), Some(77));

        next_timestamp();
        let init = network(a.update_timers(&mut buf));
        assert_eq!(table.peer(sender(&init)), Some(1));
        let resp = receive(&mut b, &init);
        let keepalive = receive(&mut a, &resp);
        b.decapsulate(None, &keepalive, &mut buf);
        assert!(accepts(&mut b, &data(&mut a)));
        assert!(accepts(&mut a, &data(&mut b)));

        // The same table again changes nothing.
        let mut a = a.with_index_table(table.clone());
        assert!(accepts(&mut a, &data(&mut b)));
    }

    /// Also with a handshake in flight and a packet behind it.
    #[test]
    fn joining_a_table_late_keeps_waiting_packets() {
        let ([mut a, mut b], [old, _]) = pair();
        let mut buf = vec![0u8; 2048];
        let first = data(&mut a); // the initiation; the packet waits
        let mut a = a.with_index_table(Arc::new(IndexTable::new()));
        assert_eq!(in_use(&old), 0);
        let resp = receive(&mut b, &first);
        assert!(matches!(
            a.decapsulate(None, &resp, &mut buf),
            TunnResult::Err(WireGuardError::UnexpectedPacket)
        ));

        next_timestamp();
        let init = network(a.update_timers(&mut buf));
        let resp = receive(&mut b, &init);
        let keepalive = receive(&mut a, &resp);
        b.decapsulate(None, &keepalive, &mut buf);
        let waiting = receive(&mut a, &[]);
        assert!(accepts(&mut b, &waiting));
    }

    /// Joining right after `new` is not a reason to send anything.
    #[test]
    fn joining_a_table_at_the_start_is_quiet() {
        let ([mut a, _], [table, _]) = pair();
        let mut buf = vec![0u8; 2048];
        assert!(matches!(a.update_timers(&mut buf), TunnResult::Done));
        assert_eq!(in_use(&table), 0);
    }

    /// A data packet with an identifier nobody has is refused before any decryption, which
    /// happens in the output buffer.
    #[test]
    fn unknown_identifier_is_refused_without_decrypting() {
        let ([mut a, mut b], [_, tb]) = pair();
        for _ in 0..crate::noise::N_SESSIONS + 1 {
            handshake(&mut a, &mut b); // every place taken
        }
        let good = data(&mut a);
        for bit in 0..32 {
            let mut msg = good.clone();
            msg[4 + bit / 8] ^= 1 << (bit % 8);
            assert_eq!(tb.peer(receiver(&msg)), None);
            let mut buf = vec![0xEE; 2048];
            assert!(matches!(
                b.decapsulate(None, &msg, &mut buf),
                TunnResult::Err(WireGuardError::NoCurrentSession)
            ));
            assert!(buf.iter().all(|byte| *byte == 0xEE));
        }
        assert!(accepts(&mut b, &good));
    }

    /// Packets of the previous session that arrive after a new one started are still good.
    #[test]
    fn previous_session_receives_late_packets() {
        let ([mut a, mut b], _) = pair();
        for _ in 0..2 * crate::noise::N_SESSIONS {
            handshake(&mut a, &mut b);
            let (to_b, to_a) = (data(&mut a), data(&mut b));
            handshake(&mut b, &mut a);
            assert!(accepts(&mut b, &to_b));
            assert!(accepts(&mut a, &to_a));
            // And they don't bring the old session back.
            let current = a.sending_session().unwrap().index();
            assert!(accepts(&mut a, &data(&mut b)));
            assert_eq!(a.sending_session().unwrap().index(), current);
        }
    }

    /// Once the current session has expired, a new one that the peer hasn't confirmed must not
    /// become the current one just for being stored in its place.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn unconfirmed_session_is_not_used_after_the_current_one_expires() {
        let ([mut a, mut b], _) = pair();
        let mut buf = vec![0u8; 2048];
        handshake(&mut a, &mut b);
        mock_instant::MockClock::advance(Duration::from_secs(181));
        b.update_timers(&mut buf);
        for i in 0..2 * crate::noise::N_SESSIONS {
            let init = initiation(&mut a);
            let _lost = receive(&mut b, &init);
            assert!(b.sending_session().is_none(), "after {i} lost answers");
        }
    }

    #[test]
    fn lookups_from_many_threads() {
        const EACH: usize = 500;
        let table = Arc::new(IndexTable::new());
        let fixed: Vec<_> = (0..50).map(|peer| table.allocate(peer)).collect();
        std::thread::scope(|s| {
            for peer in 100..104 {
                let table = &table;
                s.spawn(move || {
                    let mut mine = std::collections::VecDeque::new();
                    for _ in 0..EACH {
                        mine.push_back(table.allocate(peer));
                        if mine.len() > 10 {
                            mine.pop_front();
                        }
                        assert!(mine.iter().all(|i| table.peer(i.id()) == Some(peer)));
                    }
                });
                s.spawn(|| {
                    for _ in 0..EACH {
                        for (peer, index) in fixed.iter().enumerate() {
                            assert_eq!(table.peer(index.id()), Some(peer as u32));
                        }
                    }
                });
            }
        });
        assert_eq!(in_use(&table), fixed.len());
    }
}
