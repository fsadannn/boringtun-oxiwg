// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::PacketData;
use crate::noise::errors::WireGuardError;
use crate::noise::index_table::LocalIndex;
use parking_lot::Mutex;
use portable_atomic::{AtomicU64, AtomicUsize, Ordering};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use std::sync::Arc;

#[cfg(feature = "mock-instant")]
use mock_instant::Instant;

#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;

/// The keys and counters of one WireGuard session (one handshake).
///
/// `Tunn` hands these out as `Arc<Session>` (see `Tunn::sending_session` and
/// `Tunn::receiving_session`) so packets can be encrypted and decrypted on many threads at
/// once with [`Session::seal`] and [`Session::open`].
pub struct Session {
    pub(crate) receiving_index: u32,
    /// Keeps `receiving_index` registered, so nobody else gets it while this session exists.
    _registration: Option<Arc<LocalIndex>>,
    sending_index: u32,
    receiver: LessSafeKey,
    sender: LessSafeKey,
    sending_key_counter: AtomicU64,
    receiving_key_counter: Mutex<ReceivingKeyCounterValidator>,
    /// When the handshake that made this session completed.
    established: Instant,
    /// Tunnel MTU used to pad outgoing packets to a multiple of 16 bytes; 0 = no padding.
    mtu: AtomicUsize,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "Session: {}<- ->{}",
            self.receiving_index, self.sending_index
        )
    }
}

/// Where encrypted data resides in a data packet
const DATA_OFFSET: usize = 16;
/// The overhead of the AEAD
const AEAD_SIZE: usize = 16;
/// Plaintext is padded to a multiple of this, per the WireGuard whitepaper section 5.4.6.
const PADDING_MULTIPLE: usize = 16;
/// Most bytes that padding adds to a packet.
pub const MAX_PADDING: usize = PADDING_MULTIPLE - 1;

/// Length of `packet_len` once padded to a multiple of 16 bytes without going over the MTU,
/// like wireguard-go's `calculatePaddingSize`. A keepalive (0) stays 0. `mtu` 0 = no padding.
fn padded_len(packet_len: usize, mtu: usize) -> usize {
    if mtu == 0 {
        return packet_len;
    }
    let mut last_unit = packet_len;
    if last_unit > mtu {
        last_unit %= mtu;
    }
    let padded = last_unit.div_ceil(PADDING_MULTIPLE) * PADDING_MULTIPLE;
    packet_len + padded.min(mtu).saturating_sub(last_unit)
}

/// A new handshake is started once this many messages were sent on a session.
/// Per the WireGuard whitepaper section 5.2.
pub(crate) const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// Both initiator and responder must refuse to send or receive on a session
/// once this many messages have been processed. Per the WireGuard whitepaper
/// section 5.2: 2^64 - 2^13 - 1, the same value as wireguard-go.
pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

// Receiving buffer constants
const WORD_SIZE: u64 = 64;
const N_WORDS: u64 = 16; // Suffice to reorder 64*16 = 1024 packets; can be increased at will
const N_BITS: u64 = WORD_SIZE * N_WORDS;
/// How many packets late one may arrive and still be accepted.
pub const REPLAY_WINDOW: usize = N_BITS as usize;

#[derive(Debug, Clone, Default)]
struct ReceivingKeyCounterValidator {
    /// In order to avoid replays while allowing for some reordering of the packets, we keep a
    /// bitmap of received packets, and the value of the highest counter
    next: u64,
    /// Used to estimate packet loss
    receive_cnt: u64,
    bitmap: [u64; N_WORDS as usize],
}

impl ReceivingKeyCounterValidator {
    #[inline(always)]
    fn set_bit(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        self.bitmap[word] |= 1 << bit;
    }

    #[inline(always)]
    fn clear_bit(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        self.bitmap[word] &= !(1u64 << bit);
    }

    /// Clear the word that contains idx
    #[inline(always)]
    fn clear_word(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        self.bitmap[word] = 0;
    }

    /// Returns true if bit is set, false otherwise
    #[inline(always)]
    fn check_bit(&self, idx: u64) -> bool {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        ((self.bitmap[word] >> bit) & 1) == 1
    }

    /// Returns true if the counter was not yet received, and is not too far back
    #[inline(always)]
    fn will_accept(&self, counter: u64) -> Result<(), WireGuardError> {
        if counter >= self.next {
            // As long as the counter is growing no replay took place for sure
            return Ok(());
        }
        if counter + N_BITS < self.next {
            // Drop if too far back
            return Err(WireGuardError::InvalidCounter);
        }
        if !self.check_bit(counter) {
            Ok(())
        } else {
            Err(WireGuardError::DuplicateCounter)
        }
    }

    /// Marks the counter as received, and returns true if it is still good (in case during
    /// decryption something changed)
    #[inline(always)]
    fn mark_did_receive(&mut self, counter: u64) -> Result<(), WireGuardError> {
        if counter + N_BITS < self.next {
            // Drop if too far back
            return Err(WireGuardError::InvalidCounter);
        }
        if counter == self.next {
            // Usually the packets arrive in order, in that case we simply mark the bit and
            // increment the counter
            self.set_bit(counter);
            self.next += 1;
            return Ok(());
        }
        if counter < self.next {
            // A packet arrived out of order, check if it is valid, and mark
            if self.check_bit(counter) {
                return Err(WireGuardError::InvalidCounter);
            }
            self.set_bit(counter);
            return Ok(());
        }
        // Packets where dropped, or maybe reordered, skip them and mark unused
        if counter - self.next >= N_BITS {
            // Too far ahead, clear all the bits
            for c in self.bitmap.iter_mut() {
                *c = 0;
            }
        } else {
            let mut i = self.next;
            while i % WORD_SIZE != 0 && i < counter {
                // Clear until i aligned to word size
                self.clear_bit(i);
                i += 1;
            }
            while i + WORD_SIZE < counter {
                // Clear whole word at a time
                self.clear_word(i);
                i = (i + WORD_SIZE) & 0u64.wrapping_sub(WORD_SIZE);
            }
            while i < counter {
                // Clear any remaining bits
                self.clear_bit(i);
                i += 1;
            }
        }
        self.set_bit(counter);
        self.next = counter + 1;
        Ok(())
    }
}

impl Session {
    pub(super) fn new(
        local_index: u32,
        peer_index: u32,
        receiving_key: [u8; 32],
        sending_key: [u8; 32],
    ) -> Session {
        Session {
            receiving_index: local_index,
            _registration: None,
            sending_index: peer_index,
            receiver: LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, &receiving_key).unwrap(),
            ),
            sender: LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &sending_key).unwrap()),
            sending_key_counter: AtomicU64::new(0),
            receiving_key_counter: Mutex::new(Default::default()),
            established: Instant::now(),
            mtu: AtomicUsize::new(0),
        }
    }

    /// A session that keeps its identifier registered for as long as it exists.
    pub(super) fn with_registered_index(
        index: Arc<LocalIndex>,
        peer_index: u32,
        receiving_key: [u8; 32],
        sending_key: [u8; 32],
    ) -> Session {
        Session {
            _registration: Some(index.clone()),
            ..Session::new(index.id(), peer_index, receiving_key, sending_key)
        }
    }

    /// Returns true if receiving counter is good to use
    fn receiving_counter_quick_check(&self, counter: u64) -> Result<(), WireGuardError> {
        let counter_validator = self.receiving_key_counter.lock();
        counter_validator.will_accept(counter)
    }

    /// Returns true if receiving counter is good to use, and marks it as used {
    fn receiving_counter_mark(&self, counter: u64) -> Result<(), WireGuardError> {
        let mut counter_validator = self.receiving_key_counter.lock();
        let ret = counter_validator.mark_did_receive(counter);
        if ret.is_ok() {
            counter_validator.receive_cnt += 1;
        }
        ret
    }

    /// src - an IP packet from the interface
    /// dst - pre-allocated space to hold the encapsulating UDP packet to send over the network
    /// returns the formatted packet, or None if the session has reached
    /// REJECT_AFTER_MESSAGES and must not be used to send any more data.
    pub(super) fn format_packet_data<'a>(
        &self,
        src: &[u8],
        dst: &'a mut [u8],
    ) -> Option<&'a mut [u8]> {
        if dst.len() < src.len() + super::DATA_OVERHEAD_SZ {
            panic!("The destination buffer is too small");
        }

        let sending_key_counter = self.sending_key_counter.fetch_add(1, Ordering::Relaxed);
        if sending_key_counter >= REJECT_AFTER_MESSAGES {
            // Per the WireGuard spec, this session has exhausted its nonce
            // budget and a rekey is mandatory before further traffic. Refuse
            // to encrypt; the caller will trigger a new handshake. Hold the counter
            // there, so that refused packets can't take it past 2^64 and back to 0.
            self.sending_key_counter
                .store(REJECT_AFTER_MESSAGES, Ordering::Relaxed);
            return None;
        }

        let (message_type, rest) = dst.split_at_mut(4);
        let (receiver_index, rest) = rest.split_at_mut(4);
        let (counter, data) = rest.split_at_mut(8);

        message_type.copy_from_slice(&super::DATA.to_le_bytes());
        receiver_index.copy_from_slice(&self.sending_index.to_le_bytes());
        counter.copy_from_slice(&sending_key_counter.to_le_bytes());

        // Pad with zeros to a multiple of 16 bytes (capped by the MTU, and by the room in dst
        // so the documented dst size still works); the receiver drops the padding using the
        // length in the IP header.
        let len =
            padded_len(src.len(), self.mtu.load(Ordering::Relaxed)).min(data.len() - AEAD_SIZE);
        let n = {
            let mut nonce = [0u8; 12];
            nonce[4..12].copy_from_slice(&sending_key_counter.to_le_bytes());
            data[..src.len()].copy_from_slice(src);
            data[src.len()..len].fill(0);
            self.sender
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&[]),
                    &mut data[..len],
                )
                .map(|tag| {
                    data[len..len + AEAD_SIZE].copy_from_slice(tag.as_ref());
                    len + AEAD_SIZE
                })
                .unwrap()
        };

        Some(&mut dst[..DATA_OFFSET + n])
    }

    /// packet - a data packet we received from the network
    /// dst - pre-allocated space to hold the encapsulated IP packet, to send to the interface
    ///       dst will always take less space than src
    /// return the size of the encapsulated packet on success
    pub(super) fn receive_packet_data<'a>(
        &self,
        packet: PacketData,
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        let ct_len = packet.encrypted_encapsulated_packet.len();
        if dst.len() < ct_len {
            // This is a very incorrect use of the library, therefore panic and not error
            panic!("The destination buffer is too small");
        }
        if packet.receiver_idx != self.receiving_index {
            return Err(WireGuardError::WrongIndex);
        }
        // Per the WireGuard spec, sessions must refuse to process any
        // packets at counter values >= REJECT_AFTER_MESSAGES.
        if packet.counter >= REJECT_AFTER_MESSAGES {
            return Err(WireGuardError::InvalidCounter);
        }
        // Don't reuse counters, in case this is a replay attack we want to quickly check the counter without running expensive decryption
        self.receiving_counter_quick_check(packet.counter)?;

        let ret = {
            let mut nonce = [0u8; 12];
            nonce[4..12].copy_from_slice(&packet.counter.to_le_bytes());
            dst[..ct_len].copy_from_slice(packet.encrypted_encapsulated_packet);
            self.receiver
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&[]),
                    &mut dst[..ct_len],
                )
                .map_err(|_| WireGuardError::InvalidAeadTag)?
        };

        // After decryption is done, check counter again, and mark as received
        self.receiving_counter_mark(packet.counter)?;
        Ok(ret)
    }

    /// Returns the estimated downstream packet loss for this session
    /// The number of packets sent (or refused) on this session so far
    pub(super) fn sending_counter(&self) -> u64 {
        self.sending_key_counter.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn set_sending_counter(&self, counter: u64) {
        self.sending_key_counter.store(counter, Ordering::Relaxed);
    }

    pub(super) fn current_packet_cnt(&self) -> (u64, u64) {
        let counter_validator = self.receiving_key_counter.lock();
        (counter_validator.next, counter_validator.receive_cnt)
    }

    /// Sets the tunnel MTU used to pad outgoing packets; 0 turns padding off.
    pub(super) fn set_mtu(&self, mtu: usize) {
        self.mtu.store(mtu, Ordering::Relaxed);
    }

    /// Whether this session is older than REJECT_AFTER_TIME and must not be used any more.
    pub fn is_expired(&self) -> bool {
        self.established.elapsed() >= super::timers::REJECT_AFTER_TIME
    }

    /// Our index for this session: the `receiver_idx` of the data packets the peer sends on it.
    /// Pass it to `Tunn::note_received`.
    pub fn index(&self) -> u32 {
        self.receiving_index
    }

    /// Encrypts one IP packet (or a keepalive, if `src` is empty) into a data message in `dst`.
    ///
    /// Safe to call from many threads at once on the same session. Returns `None` once the
    /// session is too old (REJECT_AFTER_TIME) or has used up its nonces
    /// (REJECT_AFTER_MESSAGES); send through `Tunn::encapsulate` then, which queues the packet
    /// and starts a handshake. Tunnel timers and counters are not updated here: call
    /// `Tunn::note_sent` once per batch.
    ///
    /// # Panics
    /// Panics if `dst` is shorter than `src.len() + 32`.
    pub fn seal<'a>(&self, src: &[u8], dst: &'a mut [u8]) -> Option<&'a mut [u8]> {
        if self.is_expired() {
            return None;
        }
        self.format_packet_data(src, dst)
    }

    /// Decrypts a data message (from `Tunn::parse_incoming_packet`) into `dst`.
    ///
    /// Safe to call from many threads at once on the same session; replayed counters are
    /// rejected. Returns `WriteToTunnelV4`/`WriteToTunnelV6` with the IP packet, `Done` for a
    /// keepalive, or `Err`. Tunnel timers and counters are not updated here: call
    /// `Tunn::note_received` once per batch.
    ///
    /// # Panics
    /// Panics if `dst` is shorter than the encrypted payload.
    pub fn open<'a>(&self, packet: PacketData, dst: &'a mut [u8]) -> super::TunnResult<'a> {
        if self.is_expired() {
            return super::TunnResult::Err(WireGuardError::NoCurrentSession);
        }
        match self.receive_packet_data(packet, dst) {
            Ok(decrypted) => super::check_decapsulated_packet(decrypted),
            Err(e) => super::TunnResult::Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The replay window against the obvious model: a set of everything received so far.
    #[test]
    fn replay_window_matches_a_simple_model() {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut random = |below: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % below
        };
        let rounds = if cfg!(miri) { 2 } else { 200 };
        for round in 0..rounds {
            let mut c = ReceivingKeyCounterValidator::default();
            let mut seen = std::collections::HashSet::new();
            let start = if round % 2 == 0 {
                0
            } else {
                REJECT_AFTER_MESSAGES - 100_000
            };
            let mut next = 0u64; // one past the highest received
            for _ in 0..2_000 {
                let counter = match random(8) {
                    0..=2 => next.max(start),
                    3 => next.max(start) + random(5),
                    4 => next.max(start) + random(200),
                    5 if random(20) == 0 => next.max(start) + random(3 * N_BITS),
                    _ => next.saturating_sub(random(N_BITS + 70)),
                }
                .min(REJECT_AFTER_MESSAGES - 1);
                let good = counter + N_BITS >= next && !seen.contains(&counter);
                assert_eq!(c.will_accept(counter).is_ok(), good, "{counter} at {next}");
                assert_eq!(c.mark_did_receive(counter).is_ok(), good, "{counter}");
                if good {
                    seen.insert(counter);
                    next = next.max(counter + 1);
                }
            }
        }
    }

    #[test]
    fn padding_never_shrinks_or_passes_the_mtu() {
        for mtu in [0, 1, 15, 16, 17, 1280, 1420, 65535] {
            for len in (0..200)
                .chain(1270..1290)
                .chain(1410..1440)
                .chain(65500..=65535)
            {
                let padded = padded_len(len, mtu);
                assert!(padded >= len && padded < len + PADDING_MULTIPLE);
                if len <= mtu {
                    assert!(padded <= mtu, "{len} -> {padded}, MTU {mtu}");
                }
            }
        }
    }

    #[test]
    fn test_replay_counter() {
        let mut c: ReceivingKeyCounterValidator = Default::default();

        assert!(c.mark_did_receive(0).is_ok());
        assert!(c.mark_did_receive(0).is_err());
        assert!(c.mark_did_receive(1).is_ok());
        assert!(c.mark_did_receive(1).is_err());
        assert!(c.mark_did_receive(63).is_ok());
        assert!(c.mark_did_receive(63).is_err());
        assert!(c.mark_did_receive(15).is_ok());
        assert!(c.mark_did_receive(15).is_err());

        for i in 64..N_BITS + 128 {
            assert!(c.mark_did_receive(i).is_ok());
            assert!(c.mark_did_receive(i).is_err());
        }

        assert!(c.mark_did_receive(N_BITS * 3).is_ok());
        for i in 0..=N_BITS * 2 {
            assert!(matches!(
                c.will_accept(i),
                Err(WireGuardError::InvalidCounter)
            ));
            assert!(c.mark_did_receive(i).is_err());
        }
        for i in N_BITS * 2 + 1..N_BITS * 3 {
            assert!(c.will_accept(i).is_ok());
        }
        assert!(matches!(
            c.will_accept(N_BITS * 3),
            Err(WireGuardError::DuplicateCounter)
        ));

        for i in (N_BITS * 2 + 1..N_BITS * 3).rev() {
            assert!(c.mark_did_receive(i).is_ok());
            assert!(c.mark_did_receive(i).is_err());
        }

        assert!(c.mark_did_receive(N_BITS * 3 + 70).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 71).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 72).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 72 + 125).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 63).is_ok());

        assert!(c.mark_did_receive(N_BITS * 3 + 70).is_err());
        assert!(c.mark_did_receive(N_BITS * 3 + 71).is_err());
        assert!(c.mark_did_receive(N_BITS * 3 + 72).is_err());
    }

    #[test]
    fn padding_lengths() {
        // No MTU: no padding (upstream behaviour)
        assert_eq!(padded_len(0, 0), 0);
        assert_eq!(padded_len(41, 0), 41);
        // Keepalives stay empty
        assert_eq!(padded_len(0, 1420), 0);
        assert_eq!(padded_len(1, 1420), 16);
        assert_eq!(padded_len(16, 1420), 16);
        assert_eq!(padded_len(17, 1420), 32);
        // Never past the MTU
        assert_eq!(padded_len(1419, 1420), 1420);
        assert_eq!(padded_len(1420, 1420), 1420);
        assert_eq!(padded_len(1410, 1420), 1420);
        assert_eq!(padded_len(1400, 1420), 1408);
        // Bigger than the MTU (GSO/offload): only the last unit is padded
        assert_eq!(padded_len(1421, 1420), 1421 + 15);
    }

    #[test]
    fn padded_packets_round_trip() {
        let tx = Session::new(1, 2, [7u8; 32], [9u8; 32]);
        let rx = Session::new(2, 1, [9u8; 32], [7u8; 32]);
        tx.set_mtu(1420);
        for len in [0usize, 1, 15, 16, 17, 100, 1419] {
            let src = vec![0xabu8; len];
            let mut dst = vec![0u8; 2048];
            let n = tx.format_packet_data(&src, &mut dst).unwrap().len();
            assert_eq!(n, DATA_OFFSET + padded_len(len, 1420) + AEAD_SIZE);
            let packet = match crate::noise::Tunn::parse_incoming_packet(&dst[..n]).unwrap() {
                crate::noise::Packet::PacketData(p) => p,
                _ => unreachable!(),
            };
            let mut out = vec![0u8; 2048];
            let plain = rx.receive_packet_data(packet, &mut out).unwrap();
            assert_eq!(&plain[..len], &src[..]);
            assert!(plain[len..].iter().all(|&b| b == 0));
        }
        // Padding never needs a bigger dst than src.len() + 32
        let src = vec![1u8; 1401];
        let mut dst = vec![0u8; 1401 + 32];
        assert_eq!(
            tx.format_packet_data(&src, &mut dst).unwrap().len(),
            1401 + 32
        );
    }

    #[test]
    fn rejects_send_counter_at_or_past_limit() {
        // Build a Session with arbitrary keys and force the sending counter
        // to REJECT_AFTER_MESSAGES; format_packet_data must refuse to emit a
        // packet rather than reusing a nonce past the spec limit.
        let session = Session::new(0, 0, [0u8; 32], [1u8; 32]);
        session
            .sending_key_counter
            .store(REJECT_AFTER_MESSAGES, Ordering::Relaxed);

        let mut dst = vec![0u8; 256];
        assert!(session.format_packet_data(&[0u8; 32], &mut dst).is_none());
    }
}
