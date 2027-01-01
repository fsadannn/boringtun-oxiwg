// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

pub mod errors;
pub mod handshake;
pub mod rate_limiter;

mod index_table;
mod parallel;
#[cfg(test)]
mod security_tests;
mod session;
mod status;
#[cfg(all(test, feature = "mock-instant"))]
mod timer_tests;
mod timers;

pub use index_table::IndexTable;
pub use session::{Session, MAX_PADDING, REPLAY_WINDOW};
pub use timers::REJECT_AFTER_TIME;

use crate::noise::errors::WireGuardError;
use crate::noise::handshake::Handshake;
use crate::noise::rate_limiter::RateLimiter;
use crate::noise::session::REJECT_AFTER_MESSAGES;
use crate::noise::timers::{TimerName, Timers};
use crate::x25519;

use std::collections::VecDeque;
use std::convert::{TryFrom, TryInto};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

/// The default value to use for rate limiting, when no other rate limiter is defined
const PEER_HANDSHAKE_RATE_LIMIT: u64 = 10;

const IPV4_MIN_HEADER_SIZE: usize = 20;
const IPV4_LEN_OFF: usize = 2;
const IPV4_SRC_IP_OFF: usize = 12;
const IPV4_DST_IP_OFF: usize = 16;
const IPV4_IP_SZ: usize = 4;

const IPV6_MIN_HEADER_SIZE: usize = 40;
const IPV6_LEN_OFF: usize = 4;
const IPV6_SRC_IP_OFF: usize = 8;
const IPV6_DST_IP_OFF: usize = 24;
const IPV6_IP_SZ: usize = 16;

const IP_LEN_SZ: usize = 2;

const MAX_QUEUE_DEPTH: usize = 256;
/// number of sessions in the ring, better keep a PoT
const N_SESSIONS: usize = 8;

#[derive(Debug)]
pub enum TunnResult<'a> {
    Done,
    Err(WireGuardError),
    WriteToNetwork(&'a mut [u8]),
    WriteToTunnelV4(&'a mut [u8], Ipv4Addr),
    WriteToTunnelV6(&'a mut [u8], Ipv6Addr),
}

impl<'a> From<WireGuardError> for TunnResult<'a> {
    fn from(err: WireGuardError) -> TunnResult<'a> {
        TunnResult::Err(err)
    }
}

/// Tunnel represents a point-to-point WireGuard connection
pub struct Tunn {
    /// The handshake currently in progress
    handshake: handshake::Handshake,
    /// The N_SESSIONS most recent sessions. Their identifiers don't say where each one is
    sessions: [Option<Arc<session::Session>>; N_SESSIONS],
    /// Place in `sessions` of the most recently used session
    current: usize,
    /// Place in `sessions` of the last one stored
    newest: usize,
    /// Queue to store blocked packets
    packet_queue: VecDeque<Vec<u8>>,
    /// Keeps tabs on the expiring timers
    timers: timers::Timers,
    tx_bytes: usize,
    rx_bytes: usize,
    rate_limiter: Arc<RateLimiter>,
    /// Tunnel MTU for padding outgoing packets to 16 bytes; 0 = unknown, no padding.
    mtu: usize,
}

impl std::fmt::Debug for Tunn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tunn")
            .field("handshake", &self.handshake)
            .field("sessions", &self.sessions)
            .field("current", &self.current)
            .field("tx_bytes", &self.tx_bytes)
            .field("rx_bytes", &self.rx_bytes)
            .finish_non_exhaustive()
    }
}

type MessageType = u32;
const HANDSHAKE_INIT: MessageType = 1;
const HANDSHAKE_RESP: MessageType = 2;
const COOKIE_REPLY: MessageType = 3;
const DATA: MessageType = 4;

/// Length of a handshake initiation, the longest message that carries no data.
pub const HANDSHAKE_INIT_SZ: usize = 148;
const HANDSHAKE_RESP_SZ: usize = 92;
/// Length of a cookie reply.
pub const COOKIE_REPLY_SZ: usize = 64;
/// What a data message adds to the packet inside, not counting its padding.
pub const DATA_OVERHEAD_SZ: usize = 32;

#[derive(Debug)]
pub struct HandshakeInit<'a> {
    sender_idx: u32,
    unencrypted_ephemeral: &'a [u8; 32],
    encrypted_static: &'a [u8],
    encrypted_timestamp: &'a [u8],
}

#[derive(Debug)]
pub struct HandshakeResponse<'a> {
    sender_idx: u32,
    pub receiver_idx: u32,
    unencrypted_ephemeral: &'a [u8; 32],
    encrypted_nothing: &'a [u8],
}

#[derive(Debug)]
pub struct PacketCookieReply<'a> {
    pub receiver_idx: u32,
    nonce: &'a [u8],
    encrypted_cookie: &'a [u8],
}

#[derive(Debug)]
pub struct PacketData<'a> {
    pub receiver_idx: u32,
    counter: u64,
    encrypted_encapsulated_packet: &'a [u8],
}

/// Describes a packet from network
#[derive(Debug)]
pub enum Packet<'a> {
    HandshakeInit(HandshakeInit<'a>),
    HandshakeResponse(HandshakeResponse<'a>),
    PacketCookieReply(PacketCookieReply<'a>),
    PacketData(PacketData<'a>),
}

impl Tunn {
    #[inline(always)]
    pub fn parse_incoming_packet(src: &[u8]) -> Result<Packet, WireGuardError> {
        if src.len() < 4 {
            return Err(WireGuardError::InvalidPacket);
        }

        // Checks the type, as well as the reserved zero fields
        let packet_type = u32::from_le_bytes(src[0..4].try_into().unwrap());

        Ok(match (packet_type, src.len()) {
            (HANDSHAKE_INIT, HANDSHAKE_INIT_SZ) => Packet::HandshakeInit(HandshakeInit {
                sender_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                unencrypted_ephemeral: <&[u8; 32] as TryFrom<&[u8]>>::try_from(&src[8..40])
                    .expect("length already checked above"),
                encrypted_static: &src[40..88],
                encrypted_timestamp: &src[88..116],
            }),
            (HANDSHAKE_RESP, HANDSHAKE_RESP_SZ) => Packet::HandshakeResponse(HandshakeResponse {
                sender_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                receiver_idx: u32::from_le_bytes(src[8..12].try_into().unwrap()),
                unencrypted_ephemeral: <&[u8; 32] as TryFrom<&[u8]>>::try_from(&src[12..44])
                    .expect("length already checked above"),
                encrypted_nothing: &src[44..60],
            }),
            (COOKIE_REPLY, COOKIE_REPLY_SZ) => Packet::PacketCookieReply(PacketCookieReply {
                receiver_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                nonce: &src[8..32],
                encrypted_cookie: &src[32..64],
            }),
            (DATA, DATA_OVERHEAD_SZ..=std::usize::MAX) => Packet::PacketData(PacketData {
                receiver_idx: u32::from_le_bytes(src[4..8].try_into().unwrap()),
                counter: u64::from_le_bytes(src[8..16].try_into().unwrap()),
                encrypted_encapsulated_packet: &src[16..],
            }),
            _ => return Err(WireGuardError::InvalidPacket),
        })
    }

    pub fn is_expired(&self) -> bool {
        self.handshake.is_expired()
    }

    pub fn dst_address(packet: &[u8]) -> Option<IpAddr> {
        if packet.is_empty() {
            return None;
        }

        match packet[0] >> 4 {
            4 if packet.len() >= IPV4_MIN_HEADER_SIZE => {
                let addr_bytes: [u8; IPV4_IP_SZ] = packet
                    [IPV4_DST_IP_OFF..IPV4_DST_IP_OFF + IPV4_IP_SZ]
                    .try_into()
                    .unwrap();
                Some(IpAddr::from(addr_bytes))
            }
            6 if packet.len() >= IPV6_MIN_HEADER_SIZE => {
                let addr_bytes: [u8; IPV6_IP_SZ] = packet
                    [IPV6_DST_IP_OFF..IPV6_DST_IP_OFF + IPV6_IP_SZ]
                    .try_into()
                    .unwrap();
                Some(IpAddr::from(addr_bytes))
            }
            _ => None,
        }
    }

    /// Create a new tunnel using own private key and the peer public key
    ///
    /// `index` is the peer's number, the one an [`IndexTable`] gives for the identifiers of this
    /// tunnel (see [`Tunn::with_index_table`]). It is not sent to the peer.
    pub fn new(
        static_private: x25519::StaticSecret,
        peer_static_public: x25519::PublicKey,
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        index: u32,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) -> Self {
        let static_public = x25519::PublicKey::from(&static_private);

        Tunn {
            handshake: Handshake::new(
                static_private,
                static_public,
                peer_static_public,
                index,
                preshared_key,
            ),
            sessions: Default::default(),
            current: Default::default(),
            newest: Default::default(),
            tx_bytes: Default::default(),
            rx_bytes: Default::default(),

            packet_queue: VecDeque::new(),
            timers: Timers::new(persistent_keepalive, rate_limiter.is_none()),

            rate_limiter: rate_limiter.unwrap_or_else(|| {
                Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
            }),
            mtu: 0,
        }
    }

    /// Sets the MTU of the tunnel interface. Outgoing packets are then padded with zeros to a
    /// multiple of 16 bytes without going over it (WireGuard whitepaper 5.4.6), which hides
    /// their exact length. `None` (the default) sends them unpadded.
    pub fn set_mtu(&mut self, mtu: Option<u16>) {
        self.mtu = usize::from(mtu.unwrap_or(0));
        for s in self.sessions.iter().flatten() {
            s.set_mtu(self.mtu);
        }
    }

    /// Update the private key and clear existing sessions
    pub fn set_static_private(
        &mut self,
        static_private: x25519::StaticSecret,
        static_public: x25519::PublicKey,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) {
        self.timers.should_reset_rr = rate_limiter.is_none();
        self.rate_limiter = rate_limiter.unwrap_or_else(|| {
            Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
        });
        self.handshake
            .set_static_private(static_private, static_public);
        for s in &mut self.sessions {
            *s = None;
        }
    }

    /// Replace the preshared key used by subsequent handshakes.
    ///
    /// Unlike [`Tunn::set_static_private`], existing sessions and timers are kept: traffic
    /// keeps flowing on the current session, and only the next handshake (initiated or
    /// received after this call) uses the new key. A handshake initiation that is already
    /// in flight completes with the key it was sent with. `None` clears the key. The
    /// replaced key is wiped from memory.
    pub fn set_preshared_key(&mut self, preshared_key: Option<[u8; 32]>) {
        self.handshake.set_preshared_key(preshared_key);
    }

    /// Encapsulate a single packet from the tunnel interface.
    /// Returns TunnResult.
    ///
    /// # Panics
    /// Panics if dst buffer is too small.
    /// Size of dst should be at least src.len() + 32, and no less than 148 bytes.
    pub fn encapsulate<'a>(&mut self, src: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        let current = self.current;
        // Encrypt into dst using the current session, if any. We keep only
        // the resulting length so the borrow on dst is released here, which
        // lets us reuse dst for a fresh handshake on the exhausted-session
        // path below.
        let written = self.sessions[current % N_SESSIONS]
            .as_ref()
            .filter(|session| !session.is_expired())
            .and_then(|session| session.format_packet_data(src, dst).map(|p| p.len()));
        if let Some(written) = written {
            self.timer_tick(TimerName::TimeLastPacketSent);
            // Exclude Keepalive packets from timer update.
            if !src.is_empty() {
                self.timer_tick(TimerName::TimeLastDataPacketSent);
            }
            self.tx_bytes += src.len();
            return TunnResult::WriteToNetwork(&mut dst[..written]);
        }

        // Either no session is established, or the current session is older than
        // REJECT_AFTER_TIME (update_timers may not have dropped it yet), or it has
        // exhausted its REJECT_AFTER_MESSAGES nonce budget. Either way,
        // queue the packet and trigger a fresh handshake.
        // A keepalive only has to start the handshake, which ends with one.
        if !src.is_empty() {
            self.queue_packet(src);
        }
        self.format_handshake_initiation(dst, false)
    }

    /// Receives a UDP datagram from the network and parses it.
    /// Returns TunnResult.
    ///
    /// If the result is of type TunnResult::WriteToNetwork, should repeat the call with empty datagram,
    /// until TunnResult::Done is returned. If batch processing packets, it is OK to defer until last
    /// packet is processed.
    pub fn decapsulate<'a>(
        &mut self,
        src_addr: Option<IpAddr>,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        if datagram.is_empty() {
            // Indicates a repeated call
            return self.send_queued_packet(dst);
        }

        let mut cookie = [0u8; COOKIE_REPLY_SZ];
        let packet = match self
            .rate_limiter
            .verify_packet(src_addr, datagram, &mut cookie)
        {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                dst[..cookie.len()].copy_from_slice(cookie);
                return TunnResult::WriteToNetwork(&mut dst[..cookie.len()]);
            }
            Err(TunnResult::Err(e)) => return TunnResult::Err(e),
            _ => unreachable!(),
        };

        self.handle_verified_packet(packet, dst)
    }

    /// Second half of [`Tunn::decapsulate`], for packets that `RateLimiter::verify_packet`
    /// accepted.
    ///
    /// With several peers, finding out who sent a handshake initiation costs a Diffie-Hellman
    /// (`parse_handshake_anon`). Verify the packet first, or anyone can make us do that work
    /// with garbage. Never pass a packet that was not verified.
    pub fn handle_verified_packet<'a>(
        &mut self,
        packet: Packet,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        match packet {
            Packet::HandshakeInit(p) => self.handle_handshake_init(p, dst),
            Packet::HandshakeResponse(p) => self.handle_handshake_response(p, dst),
            Packet::PacketCookieReply(p) => self.handle_cookie_reply(p),
            Packet::PacketData(p) => self.handle_data(p, dst),
        }
        .unwrap_or_else(TunnResult::from)
    }

    fn handle_handshake_init<'a>(
        &mut self,
        p: HandshakeInit,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received handshake_initiation",
            remote_idx = p.sender_idx
        );

        self.handshake.check_peer_key()?;

        let (packet, session) = self.handshake.receive_handshake_initialization(p, dst)?;

        // The session's age counts from now, not from the last timer call
        self.timers.refresh();

        // Store new session in ring buffer
        let index = session.index();
        session.set_mtu(self.mtu);
        let slot = self.store_session(session);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeLastPacketSent);
        self.timer_tick_session_established(false, slot); // New session established, we are not the initiator

        tracing::debug!(message = "Sending handshake_response", local_idx = index);

        Ok(TunnResult::WriteToNetwork(packet))
    }

    fn handle_handshake_response<'a>(
        &mut self,
        p: HandshakeResponse,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received handshake_response",
            local_idx = p.receiver_idx,
            remote_idx = p.sender_idx
        );

        let session = self.handshake.receive_handshake_response(p)?;

        // A freshly established session always has counter 0, well below
        // REJECT_AFTER_MESSAGES, so format_packet_data must succeed here.
        let keepalive_packet = session
            .format_packet_data(&[], dst)
            .expect("freshly established session must accept the keepalive");
        // The session's age counts from now, not from the last timer call
        self.timers.refresh();

        // Store new session in ring buffer
        session.set_mtu(self.mtu);
        let slot = self.store_session(session);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeLastPacketSent); // The keepalive below
        self.timer_tick_session_established(true, slot); // New session established, we are the initiator
        self.set_current_session(slot);

        tracing::debug!("Sending keepalive");

        Ok(TunnResult::WriteToNetwork(keepalive_packet)) // Send a keepalive as a response
    }

    fn handle_cookie_reply<'a>(
        &mut self,
        p: PacketCookieReply,
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received cookie_reply",
            local_idx = p.receiver_idx
        );

        self.handshake.receive_cookie_reply(p)?;
        // Not TimeLastPacketReceived: anyone who sees our handshake can make this message, so it
        // doesn't prove that the peer is alive.
        self.timer_tick(TimerName::TimeCookieReceived);

        tracing::debug!("Did set cookie");

        Ok(TunnResult::Done)
    }

    /// Stores a new session in the place after the last one stored, over the oldest, and returns
    /// that place. Never in the current one's: the peer hasn't confirmed the new session yet, and
    /// may never do. Not even if the current one is gone, or the new one would start being used.
    fn store_session(&mut self, session: Session) -> usize {
        let mut slot = (self.newest + 1) % N_SESSIONS;
        if slot == self.current {
            slot = (slot + 1) % N_SESSIONS;
        }
        self.sessions[slot] = Some(Arc::new(session));
        self.newest = slot;
        slot
    }

    /// Where the session with this identifier is, if we still have it.
    fn session_slot(&self, index: u32) -> Option<usize> {
        let is_it = |slot: &usize| {
            let session = self.sessions[*slot].as_ref();
            session.is_some_and(|s| s.index() == index)
        };
        // Nearly always the current one
        Some(self.current)
            .filter(is_it)
            .or_else(|| (0..N_SESSIONS).find(is_it))
    }

    /// Update the place of the currently used session, if needed
    fn set_current_session(&mut self, new_idx: usize) {
        let cur_idx = self.current;
        if cur_idx == new_idx {
            // There is nothing to do, already using this session, this is the common case
            return;
        }
        if self.sessions[cur_idx % N_SESSIONS].is_none()
            || self.timers.session_timers[new_idx % N_SESSIONS]
                >= self.timers.session_timers[cur_idx % N_SESSIONS]
        {
            self.current = new_idx;
            tracing::debug!(message = "New session", session = new_idx);
        }
    }

    /// Decrypts a data packet, and stores the decapsulated packet in dst.
    fn handle_data<'a>(
        &mut self,
        packet: PacketData,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let r_idx = packet.receiver_idx;

        // Get the right session
        let (slot, len) = {
            let slot = self.session_slot(r_idx);
            let session = slot.and_then(|slot| Some((slot, self.sessions[slot].as_ref()?)));
            let session = session.filter(|(_, s)| !s.is_expired());
            let (slot, session) = session.ok_or_else(|| {
                tracing::trace!(message = "No current session available", remote_idx = r_idx);
                WireGuardError::NoCurrentSession
            })?;
            (slot, session.receive_packet_data(packet, dst)?.len())
        };

        self.set_current_session(slot);

        self.timer_tick(TimerName::TimeLastPacketReceived);

        if len == 0 {
            // A keepalive, which is also how the peer confirms a session it started: packets that
            // were waiting for one can go now.
            return Ok(self.send_queued_packet(dst));
        }
        Ok(self.validate_decapsulated_packet(&mut dst[..len]))
    }

    /// Formats a new handshake initiation message and store it in dst. If force_resend is true will send
    /// a new handshake, even if a handshake is already in progress (for example when a handshake times out)
    pub fn format_handshake_initiation<'a>(
        &mut self,
        dst: &'a mut [u8],
        force_resend: bool,
    ) -> TunnResult<'a> {
        // The last timer call may be long ago (a phone that was asleep), so an attempt that should
        // have ended may still look in progress: start a new one instead of waiting for it.
        self.timers.refresh();
        let in_progress = self.handshake.is_in_progress() && !self.timers.attempt_is_over();
        if in_progress && !force_resend {
            return TunnResult::Done;
        }

        if let Err(e) = self.handshake.check_peer_key() {
            return TunnResult::Err(e);
        }

        if self.handshake.is_expired() {
            self.timers.clear();
        }

        let starting_new_handshake = !in_progress;

        match self.handshake.format_handshake_initiation(dst) {
            Ok(packet) => {
                tracing::debug!("Sending handshake_initiation");

                if starting_new_handshake {
                    self.timer_tick(TimerName::TimeLastHandshakeStarted);
                }
                self.timer_tick(TimerName::TimeLastPacketSent);
                self.timers
                    .unanswered_since
                    .get_or_insert_with(std::time::Instant::now);
                TunnResult::WriteToNetwork(packet)
            }
            Err(e) => TunnResult::Err(e),
        }
    }

    /// Check if an IP packet is v4 or v6, truncate to the length indicated by the length field
    /// Returns the truncated packet and the source IP as TunnResult
    fn validate_decapsulated_packet<'a>(&mut self, packet: &'a mut [u8]) -> TunnResult<'a> {
        let result = check_decapsulated_packet(packet);
        if let TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) = &result {
            self.timer_tick(TimerName::TimeLastDataPacketReceived);
            self.rx_bytes += p.len();
        }
        result
    }

    /// Get a packet from the queue, and try to encapsulate it
    fn send_queued_packet<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        // Leave it there without a session to send it with. Starting a handshake from here would
        // discard the one in flight: if both sides start one at once, each would drop the
        // handshake the other is answering, time after time.
        let ready = self.packet_queue.front().is_some_and(|packet| {
            packet.len() + DATA_OVERHEAD_SZ <= dst.len()
                && self.sessions[self.current % N_SESSIONS]
                    .as_ref()
                    .is_some_and(|s| !s.is_expired() && s.sending_counter() < REJECT_AFTER_MESSAGES)
        });
        if !ready {
            return TunnResult::Done;
        }
        if let Some(packet) = self.dequeue_packet() {
            match self.encapsulate(&packet, dst) {
                TunnResult::Err(_) => {
                    // On error, return packet to the queue
                    self.requeue_packet(packet);
                }
                r => return r,
            }
        }
        TunnResult::Done
    }

    /// Push packet to the back of the queue
    fn queue_packet(&mut self, packet: &[u8]) {
        if self.packet_queue.len() >= MAX_QUEUE_DEPTH {
            // Make room: the packet that waited longest is the least likely to be of use still
            self.packet_queue.pop_front();
        }
        self.packet_queue.push_back(packet.to_vec());
    }

    /// Push packet to the front of the queue
    fn requeue_packet(&mut self, packet: Vec<u8>) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            // Drop if too many are already in queue: it is older than all of them
            self.packet_queue.push_front(packet);
        }
    }

    fn dequeue_packet(&mut self) -> Option<Vec<u8>> {
        self.packet_queue.pop_front()
    }

    fn estimate_loss(&self) -> f32 {
        let session_idx = self.current;

        let mut weight = 9.0;
        let mut cur_avg = 0.0;
        let mut total_weight = 0.0;

        for i in 0..N_SESSIONS {
            if let Some(ref session) = self.sessions[(session_idx.wrapping_sub(i)) % N_SESSIONS] {
                let (expected, received) = session.current_packet_cnt();

                let loss = if expected == 0 {
                    0.0
                } else {
                    1.0 - received as f32 / expected as f32
                };

                cur_avg += loss * weight;
                total_weight += weight;
                weight /= 3.0;
            }
        }

        if total_weight == 0.0 {
            0.0
        } else {
            cur_avg / total_weight
        }
    }

    /// Return stats from the tunnel:
    /// * Time since last handshake in seconds
    /// * Data bytes sent
    /// * Data bytes received
    pub fn stats(&self) -> (Option<Duration>, usize, usize, f32, Option<u32>) {
        let time = self.time_since_last_handshake();
        let tx_bytes = self.tx_bytes;
        let rx_bytes = self.rx_bytes;
        let loss = self.estimate_loss();
        let rtt = self.handshake.last_rtt;

        (time, tx_bytes, rx_bytes, loss, rtt)
    }
}

/// Checks that a decrypted packet is an IPv4 or IPv6 packet and truncates it to the length in
/// its header. Returns `Done` for a keepalive (empty packet). Touches no tunnel state.
fn check_decapsulated_packet(packet: &mut [u8]) -> TunnResult<'_> {
    let (computed_len, src_ip_address) = match packet.len() {
        0 => return TunnResult::Done, // This is keepalive, and not an error
        _ if packet[0] >> 4 == 4 && packet.len() >= IPV4_MIN_HEADER_SIZE => {
            let len_bytes: [u8; IP_LEN_SZ] = packet[IPV4_LEN_OFF..IPV4_LEN_OFF + IP_LEN_SZ]
                .try_into()
                .unwrap();
            let addr_bytes: [u8; IPV4_IP_SZ] = packet
                [IPV4_SRC_IP_OFF..IPV4_SRC_IP_OFF + IPV4_IP_SZ]
                .try_into()
                .unwrap();
            (
                u16::from_be_bytes(len_bytes) as usize,
                IpAddr::from(addr_bytes),
            )
        }
        _ if packet[0] >> 4 == 6 && packet.len() >= IPV6_MIN_HEADER_SIZE => {
            let len_bytes: [u8; IP_LEN_SZ] = packet[IPV6_LEN_OFF..IPV6_LEN_OFF + IP_LEN_SZ]
                .try_into()
                .unwrap();
            let addr_bytes: [u8; IPV6_IP_SZ] = packet
                [IPV6_SRC_IP_OFF..IPV6_SRC_IP_OFF + IPV6_IP_SZ]
                .try_into()
                .unwrap();
            (
                u16::from_be_bytes(len_bytes) as usize + IPV6_MIN_HEADER_SIZE,
                IpAddr::from(addr_bytes),
            )
        }
        _ => return TunnResult::Err(WireGuardError::InvalidPacket),
    };

    // An IPv4 length shorter than the header is not a packet (for IPv6 it can't happen).
    if computed_len > packet.len() || computed_len < IPV4_MIN_HEADER_SIZE {
        return TunnResult::Err(WireGuardError::InvalidPacket);
    }

    match src_ip_address {
        IpAddr::V4(addr) => TunnResult::WriteToTunnelV4(&mut packet[..computed_len], addr),
        IpAddr::V6(addr) => TunnResult::WriteToTunnelV6(&mut packet[..computed_len], addr),
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "mock-instant")]
    use crate::noise::timers::{MAX_JITTER_MS, REKEY_AFTER_TIME, REKEY_TIMEOUT};

    use super::*;

    fn create_two_tuns() -> (Tunn, Tunn) {
        let my_secret_key = x25519_dalek::StaticSecret::random();
        let my_public_key = x25519_dalek::PublicKey::from(&my_secret_key);
        let my_idx = getrandom::u32().unwrap();

        let their_secret_key = x25519_dalek::StaticSecret::random();
        let their_public_key = x25519_dalek::PublicKey::from(&their_secret_key);
        let their_idx = getrandom::u32().unwrap();

        let my_tun = Tunn::new(my_secret_key, their_public_key, None, None, my_idx, None);

        let their_tun = Tunn::new(their_secret_key, my_public_key, None, None, their_idx, None);

        (my_tun, their_tun)
    }

    fn create_handshake_init(tun: &mut Tunn) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_init = tun.format_handshake_initiation(&mut dst, false);
        assert!(matches!(handshake_init, TunnResult::WriteToNetwork(_)));
        let handshake_init = if let TunnResult::WriteToNetwork(sent) = handshake_init {
            sent
        } else {
            unreachable!();
        };

        handshake_init.into()
    }

    fn create_handshake_response(tun: &mut Tunn, handshake_init: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_resp = tun.decapsulate(None, handshake_init, &mut dst);
        assert!(matches!(handshake_resp, TunnResult::WriteToNetwork(_)));

        let handshake_resp = if let TunnResult::WriteToNetwork(sent) = handshake_resp {
            sent
        } else {
            unreachable!();
        };

        handshake_resp.into()
    }

    fn parse_handshake_resp(tun: &mut Tunn, handshake_resp: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, handshake_resp, &mut dst);
        assert!(matches!(keepalive, TunnResult::WriteToNetwork(_)));

        let keepalive = if let TunnResult::WriteToNetwork(sent) = keepalive {
            sent
        } else {
            unreachable!();
        };

        keepalive.into()
    }

    fn parse_keepalive(tun: &mut Tunn, keepalive: &[u8]) {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, keepalive, &mut dst);
        assert!(matches!(keepalive, TunnResult::Done));
    }

    fn create_two_tuns_and_handshake() -> (Tunn, Tunn) {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);

        (my_tun, their_tun)
    }

    fn create_ipv4_udp_packet() -> Vec<u8> {
        let header =
            etherparse::PacketBuilder::ipv4([192, 168, 1, 2], [192, 168, 1, 3], 5).udp(5678, 23);
        let payload = [0, 1, 2, 3];
        let mut packet = Vec::<u8>::with_capacity(header.size(payload.len()));
        header.write(&mut packet, &payload).unwrap();
        packet
    }

    #[cfg(feature = "mock-instant")]
    fn update_timer_results_in_handshake(tun: &mut Tunn) {
        let mut dst = vec![0u8; 2048];
        let result = tun.update_timers(&mut dst);
        assert!(matches!(result, TunnResult::WriteToNetwork(_)));
        let packet_data = if let TunnResult::WriteToNetwork(data) = result {
            data
        } else {
            unreachable!();
        };
        let packet = Tunn::parse_incoming_packet(packet_data).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    fn set_current_sending_counter(tun: &Tunn, counter: u64) {
        tun.sessions[tun.current % N_SESSIONS]
            .as_ref()
            .expect("a session is established")
            .set_sending_counter(counter);
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn time_since_last_received() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        assert!(my_tun.time_since_last_received().is_none());
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
        assert!(my_tun.time_since_last_received().unwrap() < Duration::from_secs(1));

        mock_instant::MockClock::advance(Duration::from_secs(5));
        let mut dst = vec![0u8; 2048];
        my_tun.update_timers(&mut dst);
        their_tun.update_timers(&mut dst);
        let quiet = my_tun.time_since_last_received().unwrap();
        assert!(quiet >= Duration::from_secs(5), "{quiet:?}");

        assert!(carries_packet(&mut their_tun, &mut my_tun));
        assert!(my_tun.time_since_last_received().unwrap() < Duration::from_secs(1));
    }

    /// Delivers datagrams between two tunnels until no more are produced. Returns how many IP
    /// packets each side received (index 0: `peers[0]`).
    #[cfg(feature = "mock-instant")]
    fn deliver(peers: [&mut Tunn; 2], mut wire: Vec<(usize, Vec<u8>)>) -> [usize; 2] {
        let mut got = [0usize; 2];
        let [a, b] = peers;
        let tuns = [a, b];
        let mut dst = vec![0u8; 2048];
        while let Some((to, datagram)) = wire.pop() {
            let mut input = datagram;
            loop {
                match tuns[to].decapsulate(None, &input, &mut dst) {
                    TunnResult::WriteToNetwork(out) => wire.push((1 - to, out.to_vec())),
                    TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {
                        got[to] += 1
                    }
                    _ => break,
                }
                // Repeat with an empty datagram to flush packets queued during a handshake.
                input = Vec::new();
            }
        }
        got
    }

    /// Upstream issue #495 reported 0.7.1 sessions going one-way deaf 15-30 s after each
    /// handshake (client keepalive 25 s, update_timers every 250 ms, steady traffic). Run that
    /// pattern for 10 minutes of mocked time, across several rekeys, and check that traffic
    /// keeps flowing both ways all the time.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn no_one_way_deaf_windows_across_rekeys() {
        let client_key = x25519_dalek::StaticSecret::random();
        let server_key = x25519_dalek::StaticSecret::random();
        let client_pub = x25519_dalek::PublicKey::from(&client_key);
        let server_pub = x25519_dalek::PublicKey::from(&server_key);
        let mut client = Tunn::new(client_key, server_pub, None, Some(25), 1, None);
        let mut server = Tunn::new(server_key, client_pub, None, None, 2, None);
        client.set_mtu(Some(1420));
        server.set_mtu(Some(1420));

        let tick = Duration::from_millis(250);
        let ticks = 4 * 600;
        let (mut sent, mut got) = ([0usize; 2], [0usize; 2]);
        let mut last_heard = [0usize; 2];
        let mut longest_silence = [0usize; 2];
        let mut handshakes = 0;
        let mut dst = vec![0u8; 2048];
        for t in 0..ticks {
            mock_instant::MockClock::advance(tick);
            let mut wire = Vec::new();
            for (i, tun) in [&mut client, &mut server].into_iter().enumerate() {
                if let TunnResult::WriteToNetwork(out) = tun.update_timers(&mut dst) {
                    if matches!(
                        Tunn::parse_incoming_packet(out),
                        Ok(Packet::HandshakeInit(_))
                    ) {
                        handshakes += 1;
                    }
                    wire.push((1 - i, out.to_vec()));
                }
            }
            // The client sends a request every tick, the server answers each one.
            let packet = create_ipv4_udp_packet();
            if let TunnResult::WriteToNetwork(out) = client.encapsulate(&packet, &mut dst) {
                wire.push((1, out.to_vec()));
            }
            sent[1] += 1;
            let before = got;
            let r = deliver([&mut client, &mut server], wire);
            got[0] += r[0];
            got[1] += r[1];
            let answers = got[1] - before[1];
            let mut wire = Vec::new();
            for _ in 0..answers {
                if let TunnResult::WriteToNetwork(out) = server.encapsulate(&packet, &mut dst) {
                    wire.push((0, out.to_vec()));
                }
                sent[0] += 1;
            }
            let r = deliver([&mut client, &mut server], wire);
            got[0] += r[0];
            got[1] += r[1];
            for i in 0..2 {
                if got[i] > before[i] {
                    last_heard[i] = t;
                }
                longest_silence[i] = longest_silence[i].max(t - last_heard[i]);
            }
        }
        // 10 minutes at REKEY_AFTER_TIME (120 s): several handshakes happened.
        assert!(handshakes >= 4, "only {handshakes} handshakes");
        assert_eq!(got, sent, "packets lost");
        assert!(
            longest_silence.iter().all(|&s| s <= 1),
            "a side went quiet for {longest_silence:?} ticks"
        );
    }

    #[test]
    fn padded_packets_with_mtu() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        my_tun.set_mtu(Some(1420));
        let packet = create_ipv4_udp_packet();
        assert_eq!(packet.len(), 32);
        let mut packet = packet[..31].to_vec(); // 31 bytes of IP: padded to 32
        packet[3] = 31; // IPv4 total length
        let mut dst = vec![0u8; 2048];
        let sent = match my_tun.encapsulate(&packet, &mut dst) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(sent.len(), 32 + 32);
        let mut out = vec![0u8; 2048];
        match their_tun.decapsulate(None, &sent, &mut out) {
            TunnResult::WriteToTunnelV4(p, _) => assert_eq!(p, &packet[..]),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rekey_after_messages_starts_a_handshake_on_either_side() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));

        // The responder rekeys too, not only the initiator
        for tun in [&mut their_tun, &mut my_tun] {
            set_current_sending_counter(tun, session::REKEY_AFTER_MESSAGES);
            let mut dst = vec![0u8; 2048];
            let TunnResult::WriteToNetwork(out) = tun.update_timers(&mut dst) else {
                panic!("expected a handshake initiation");
            };
            assert!(matches!(
                Tunn::parse_incoming_packet(out),
                Ok(Packet::HandshakeInit(_))
            ));
        }
    }

    #[test]
    fn exhausted_session_queues_the_packet_and_starts_a_handshake() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        set_current_sending_counter(&my_tun, session::REJECT_AFTER_MESSAGES);

        let mut dst = vec![0u8; 2048];
        let packet = create_ipv4_udp_packet();
        let TunnResult::WriteToNetwork(out) = my_tun.encapsulate(&packet, &mut dst) else {
            panic!("expected a handshake initiation");
        };
        assert!(matches!(
            Tunn::parse_incoming_packet(out),
            Ok(Packet::HandshakeInit(_))
        ));
        assert_eq!(my_tun.packet_queue.len(), 1);
    }

    /// An IP packet that can be told apart from others by its last bytes.
    fn numbered_packet(id: u16) -> Vec<u8> {
        let mut packet = create_ipv4_udp_packet();
        let at = packet.len() - 2;
        packet[at..].copy_from_slice(&id.to_be_bytes());
        packet
    }

    #[test]
    fn full_queue_drops_the_oldest_packets() {
        const EXTRA: usize = 10;
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let mut dst = vec![0u8; 2048];
        let init = create_handshake_init(&mut my_tun);
        for id in 0..MAX_QUEUE_DEPTH + EXTRA {
            let result = my_tun.encapsulate(&numbered_packet(id as u16), &mut dst);
            assert!(matches!(result, TunnResult::Done));
        }
        assert_eq!(my_tun.packet_queue.len(), MAX_QUEUE_DEPTH);

        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
        let mut out = vec![0u8; 2048];
        for id in EXTRA..MAX_QUEUE_DEPTH + EXTRA {
            let TunnResult::WriteToNetwork(msg) = my_tun.decapsulate(None, &[], &mut dst) else {
                panic!("packet {id} is missing");
            };
            match their_tun.decapsulate(None, msg, &mut out) {
                TunnResult::WriteToTunnelV4(p, _) => assert_eq!(p, numbered_packet(id as u16)),
                other => panic!("{other:?}"),
            }
        }
        assert!(matches!(
            my_tun.decapsulate(None, &[], &mut dst),
            TunnResult::Done
        ));
    }

    /// A packet that couldn't be sent goes back to its place, unless the queue filled up.
    #[test]
    fn requeued_packet_does_not_push_out_newer_ones() {
        let (mut my_tun, _) = create_two_tuns();
        for id in 1..MAX_QUEUE_DEPTH {
            my_tun.queue_packet(&numbered_packet(id as u16));
        }
        my_tun.requeue_packet(numbered_packet(0));
        let ids = |tun: &Tunn| -> Vec<u16> {
            let id = |p: &Vec<u8>| u16::from_be_bytes([p[p.len() - 2], p[p.len() - 1]]);
            tun.packet_queue.iter().map(id).collect()
        };
        let all: Vec<u16> = (0..MAX_QUEUE_DEPTH as u16).collect();
        assert_eq!(ids(&my_tun), all);
        my_tun.requeue_packet(numbered_packet(999));
        assert_eq!(ids(&my_tun), all);
    }

    #[test]
    fn create_two_tunnels_linked_to_eachother() {
        let (_my_tun, _their_tun) = create_two_tuns();
    }

    #[test]
    fn handshake_init() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    fn handshake_init_and_response() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let packet = Tunn::parse_incoming_packet(&resp).unwrap();
        assert!(matches!(packet, Packet::HandshakeResponse(_)));
    }

    #[test]
    fn full_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        let packet = Tunn::parse_incoming_packet(&keepalive).unwrap();
        assert!(matches!(packet, Packet::PacketData(_)));
    }

    #[test]
    fn full_handshake_plus_timers() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        // Time has not yet advanced so their is nothing to do
        assert!(matches!(my_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn persistent_keepalive_starts_immediately() {
        let my_secret_key = x25519::StaticSecret::random();
        let my_public_key = x25519::PublicKey::from(&my_secret_key);
        let their_secret_key = x25519::StaticSecret::random();
        let their_public_key = x25519::PublicKey::from(&their_secret_key);
        let mut my_tun = Tunn::new(my_secret_key, their_public_key, None, Some(25), 1, None);
        let mut their_tun = Tunn::new(their_secret_key, my_public_key, None, None, 2, None);
        let mut dst = [0; 148];

        let TunnResult::WriteToNetwork(init) = my_tun.update_timers(&mut dst) else {
            panic!("expected the first timer update to initiate a handshake");
        };
        assert!(matches!(
            Tunn::parse_incoming_packet(init),
            Ok(Packet::HandshakeInit(_))
        ));
        let response = create_handshake_response(&mut their_tun, init);
        let keepalive = parse_handshake_resp(&mut my_tun, &response);
        parse_keepalive(&mut their_tun, &keepalive);

        mock_instant::MockClock::advance(Duration::from_secs(24));
        assert!(matches!(my_tun.update_timers(&mut dst), TunnResult::Done));

        mock_instant::MockClock::advance(Duration::from_secs(1));
        let TunnResult::WriteToNetwork(keepalive) = my_tun.update_timers(&mut dst) else {
            panic!("expected a keepalive after the configured interval");
        };
        assert!(matches!(
            Tunn::parse_incoming_packet(keepalive),
            Ok(Packet::PacketData(_))
        ));
        parse_keepalive(&mut their_tun, keepalive);
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn new_handshake_after_two_mins() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];

        // Advance time 1 second and "send" 1 packet so that we send a handshake
        // after the timeout
        mock_instant::MockClock::advance(Duration::from_secs(1));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Done
        ));
        let sent_packet_buf = create_ipv4_udp_packet();
        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));

        //Advance to timeout
        mock_instant::MockClock::advance(REKEY_AFTER_TIME);
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        update_timer_results_in_handshake(&mut my_tun);
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn handshake_no_resp_rekey_timeout() {
        let (mut my_tun, _their_tun) = create_two_tuns();

        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));

        mock_instant::MockClock::advance(
            REKEY_TIMEOUT + Duration::from_millis(MAX_JITTER_MS.into()),
        );
        update_timer_results_in_handshake(&mut my_tun)
    }

    /// Runs `secs` of mocked time against a peer that never answers, one timer call every
    /// `step`, and returns when each handshake initiation went out.
    #[cfg(feature = "mock-instant")]
    fn initiations_without_answer(tun: &mut Tunn, step: Duration, secs: u64) -> Vec<Duration> {
        let mut dst = vec![0u8; 2048];
        let mut now = Duration::ZERO;
        let mut sent = Vec::new();
        while now < Duration::from_secs(secs) {
            mock_instant::MockClock::advance(step);
            now += step;
            if let TunnResult::WriteToNetwork(out) = tun.update_timers(&mut dst) {
                assert!(matches!(
                    Tunn::parse_incoming_packet(out),
                    Ok(Packet::HandshakeInit(_))
                ));
                sent.push(now);
            }
        }
        sent
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn handshake_retries_have_jitter() {
        let mut gaps = Vec::new();
        for _ in 0..5 {
            let (mut my_tun, _their_tun) = create_two_tuns();
            create_handshake_init(&mut my_tun);
            let sent = initiations_without_answer(&mut my_tun, Duration::from_millis(1), 80);
            assert!(sent.len() >= 14, "{sent:?}");
            gaps.extend(sent.windows(2).map(|w| w[1] - w[0]));
        }
        let max = REKEY_TIMEOUT + Duration::from_millis(MAX_JITTER_MS.into());
        assert!(
            gaps.iter().all(|g| (REKEY_TIMEOUT..=max).contains(g)),
            "{gaps:?}"
        );
        assert!(gaps.iter().any(|g| *g != gaps[0]), "{gaps:?}");
    }

    /// A peer that is away for longer than REKEY_ATTEMPT_TIME: the persistent keepalive keeps
    /// trying, and the tunnel comes back by itself once the peer answers.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn persistent_keepalive_retries_after_giving_up() {
        let my_key = x25519::StaticSecret::random();
        let their_key = x25519::StaticSecret::random();
        let my_public = x25519::PublicKey::from(&my_key);
        let their_public = x25519::PublicKey::from(&their_key);
        let mut my_tun = Tunn::new(my_key, their_public, None, Some(25), 1, None);
        let mut their_tun = Tunn::new(their_key, my_public, None, None, 2, None);
        let step = Duration::from_millis(250);
        let sent = initiations_without_answer(&mut my_tun, step, 600);

        // Rounds of attempts for 90 s, then a pause of one keepalive interval.
        let pauses: Vec<_> = sent
            .windows(2)
            .map(|w| w[1] - w[0])
            .filter(|gap| *gap > Duration::from_secs(6))
            .collect();
        assert!(pauses.len() >= 4, "{sent:?}");
        assert!(
            pauses.iter().all(|gap| *gap <= Duration::from_secs(25 + 6)),
            "{pauses:?}"
        );

        // Stop in the pause, with the handshake expired: the next keepalive reconnects.
        let mut dst = vec![0u8; 2048];
        while !my_tun.is_expired() {
            mock_instant::MockClock::advance(step);
            my_tun.update_timers(&mut dst);
        }
        let mut waited = Duration::ZERO;
        let init = loop {
            mock_instant::MockClock::advance(step);
            waited += step;
            assert!(waited <= Duration::from_secs(25), "no new attempt");
            their_tun.update_timers(&mut []);
            if let TunnResult::WriteToNetwork(out) = my_tun.update_timers(&mut dst) {
                break out.to_vec();
            }
        };
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
        assert!(carries_packet(&mut my_tun, &mut their_tun));
        assert!(carries_packet(&mut their_tun, &mut my_tun));
    }

    /// Without a persistent keepalive nothing is sent after giving up, until there is a packet.
    #[test]
    #[cfg(feature = "mock-instant")]
    fn no_retries_after_giving_up_without_keepalive() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        create_handshake_init(&mut my_tun);
        let sent = initiations_without_answer(&mut my_tun, Duration::from_millis(250), 600);
        assert!(*sent.last().unwrap() < Duration::from_secs(90), "{sent:?}");
        assert!(my_tun.is_expired());

        let mut dst = vec![0u8; 2048];
        assert!(matches!(
            my_tun.encapsulate(&create_ipv4_udp_packet(), &mut dst),
            TunnResult::WriteToNetwork(_)
        ));
    }

    #[test]
    fn one_ip_packet() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];
        let mut their_dst = [0u8; 1024];

        let sent_packet_buf = create_ipv4_udp_packet();

        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));
        let data = if let TunnResult::WriteToNetwork(sent) = data {
            sent
        } else {
            unreachable!();
        };

        let data = their_tun.decapsulate(None, data, &mut their_dst);
        assert!(matches!(data, TunnResult::WriteToTunnelV4(..)));
        let recv_packet_buf = if let TunnResult::WriteToTunnelV4(recv, _addr) = data {
            recv
        } else {
            unreachable!();
        };
        assert_eq!(sent_packet_buf, recv_packet_buf);
    }

    const PSK: [u8; 32] = [0xA7; 32];
    const OTHER_PSK: [u8; 32] = [0x5C; 32];

    /// Two tunnels that know each other, the PSK given to each side at creation.
    fn create_two_tuns_with_psk(mine: Option<[u8; 32]>, theirs: Option<[u8; 32]>) -> (Tunn, Tunn) {
        let my_secret_key = x25519_dalek::StaticSecret::random();
        let my_public_key = x25519_dalek::PublicKey::from(&my_secret_key);
        let their_secret_key = x25519_dalek::StaticSecret::random();
        let their_public_key = x25519_dalek::PublicKey::from(&their_secret_key);
        let my_tun = Tunn::new(
            my_secret_key,
            their_public_key,
            mine,
            None,
            getrandom::u32().unwrap(),
            None,
        );
        let their_tun = Tunn::new(
            their_secret_key,
            my_public_key,
            theirs,
            None,
            getrandom::u32().unwrap(),
            None,
        );
        (my_tun, their_tun)
    }

    /// Handshake timestamps must strictly increase; with mocked time nothing advances on its own.
    /// This fork rounds them down to 2^24 ns (~16.8 ms), so step past that.
    fn advance_clock() {
        #[cfg(feature = "mock-instant")]
        mock_instant::MockClock::advance(Duration::from_millis(20));
        #[cfg(not(feature = "mock-instant"))]
        std::thread::sleep(Duration::from_millis(20));
    }

    /// Force a fresh handshake initiation regardless of the handshake state.
    fn force_handshake_init(tun: &mut Tunn) -> Vec<u8> {
        advance_clock();
        let mut dst = vec![0u8; 2048];
        match tun.format_handshake_initiation(&mut dst, true) {
            TunnResult::WriteToNetwork(sent) => sent.to_vec(),
            other => panic!("expected a handshake initiation, got {:?}", other),
        }
    }

    /// Run a full handshake initiated by `initiator`; Ok when the initiator accepted the response.
    fn try_handshake(initiator: &mut Tunn, responder: &mut Tunn) -> Result<(), WireGuardError> {
        let init = force_handshake_init(initiator);
        let resp = create_handshake_response(responder, &init);
        let mut dst = vec![0u8; 2048];
        match initiator.decapsulate(None, &resp, &mut dst) {
            TunnResult::WriteToNetwork(keepalive) => {
                let keepalive = keepalive.to_vec();
                parse_keepalive(responder, &keepalive);
                Ok(())
            }
            TunnResult::Err(e) => Err(e),
            other => panic!("unexpected handshake result {:?}", other),
        }
    }

    /// One IP packet from `from` to `to` over the current session; true if it arrived intact.
    fn carries_packet(from: &mut Tunn, to: &mut Tunn) -> bool {
        let sent = create_ipv4_udp_packet();
        let mut from_dst = [0u8; 1024];
        let mut to_dst = [0u8; 1024];
        let data = match from.encapsulate(&sent, &mut from_dst) {
            TunnResult::WriteToNetwork(data) => data,
            _ => return false,
        };
        match to.decapsulate(None, data, &mut to_dst) {
            TunnResult::WriteToTunnelV4(recv, _) => recv == &sent[..],
            _ => false,
        }
    }

    #[test]
    fn set_preshared_key_keeps_the_current_session() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        assert!(carries_packet(&mut my_tun, &mut their_tun));

        my_tun.set_preshared_key(Some(PSK));
        their_tun.set_preshared_key(Some(PSK));

        assert!(carries_packet(&mut my_tun, &mut their_tun));
        assert!(carries_packet(&mut their_tun, &mut my_tun));
        // Timers were not reset: the established session is still considered fresh.
        assert!(matches!(my_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        assert!(carries_packet(&mut my_tun, &mut their_tun));
    }

    #[test]
    fn next_handshake_uses_the_new_preshared_key() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        my_tun.set_preshared_key(Some(PSK));
        their_tun.set_preshared_key(Some(PSK));

        // Either side may start the next handshake.
        try_handshake(&mut my_tun, &mut their_tun).expect("handshake with matching PSK");
        assert!(carries_packet(&mut my_tun, &mut their_tun));
        assert!(carries_packet(&mut their_tun, &mut my_tun));
        try_handshake(&mut their_tun, &mut my_tun).expect("handshake with matching PSK");
        assert!(carries_packet(&mut my_tun, &mut their_tun));
        assert!(carries_packet(&mut their_tun, &mut my_tun));
    }

    #[test]
    fn next_handshake_fails_against_a_peer_without_the_preshared_key() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        my_tun.set_preshared_key(Some(PSK));
        assert!(matches!(
            try_handshake(&mut my_tun, &mut their_tun),
            Err(WireGuardError::InvalidAeadTag)
        ));
        assert!(matches!(
            try_handshake(&mut their_tun, &mut my_tun),
            Err(WireGuardError::InvalidAeadTag)
        ));

        // Different keys on both sides fail the same way.
        their_tun.set_preshared_key(Some(OTHER_PSK));
        assert!(matches!(
            try_handshake(&mut my_tun, &mut their_tun),
            Err(WireGuardError::InvalidAeadTag)
        ));
    }

    #[test]
    fn clearing_the_preshared_key_restores_handshakes_with_a_peer_without_one() {
        let (mut my_tun, mut their_tun) = create_two_tuns_with_psk(Some(PSK), None);
        assert!(try_handshake(&mut my_tun, &mut their_tun).is_err());

        my_tun.set_preshared_key(None);
        try_handshake(&mut my_tun, &mut their_tun).expect("handshake after clearing the PSK");
        assert!(carries_packet(&mut my_tun, &mut their_tun));
        assert!(carries_packet(&mut their_tun, &mut my_tun));
    }

    #[test]
    fn preshared_key_given_to_new_still_works() {
        let (mut my_tun, mut their_tun) = create_two_tuns_with_psk(Some(PSK), Some(PSK));
        try_handshake(&mut my_tun, &mut their_tun).expect("handshake with matching PSK");
        assert!(carries_packet(&mut my_tun, &mut their_tun));
    }

    #[test]
    fn initiation_in_flight_completes_with_the_preshared_key_it_was_sent_with() {
        // Neither side holds a PSK when the initiation leaves.
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = force_handshake_init(&mut my_tun);
        // The key changes while the initiation is in flight; the peer answers without one.
        my_tun.set_preshared_key(Some(PSK));
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);
        assert!(carries_packet(&mut my_tun, &mut their_tun));

        // The handshake after that uses the new key.
        assert!(try_handshake(&mut my_tun, &mut their_tun).is_err());
        their_tun.set_preshared_key(Some(PSK));
        try_handshake(&mut my_tun, &mut their_tun).expect("handshake with matching PSK");
    }

    #[test]
    fn debug_output_never_contains_the_preshared_key() {
        let (mut my_tun, mut their_tun) = create_two_tuns_with_psk(Some(PSK), Some(PSK));
        // In flight, so the init state holding a PSK snapshot exists too.
        let _init = force_handshake_init(&mut my_tun);
        their_tun.set_preshared_key(Some(OTHER_PSK));

        // Any 8 consecutive key bytes, in hex or decimal-array form, whitespace ignored.
        let leaks = |psk: &[u8; 32], s: &str| {
            let compact: String = s.split_whitespace().collect::<String>().to_lowercase();
            let hex: String = psk[..8].iter().map(|b| format!("{:02x}", b)).collect();
            let dec: Vec<String> = psk[..8].iter().map(|b| b.to_string()).collect();
            compact.contains(&hex) || compact.contains(&dec.join(","))
        };
        for (tun, psk) in [(&my_tun, &PSK), (&their_tun, &OTHER_PSK)] {
            let plain = format!("{:?}", tun);
            let pretty = format!("{:#?}", tun);
            for s in [&plain, &pretty] {
                assert!(!leaks(psk, s), "PSK leaked through Debug: {}", s);
                assert!(s.contains("<redacted>"), "PSK field not redacted: {}", s);
            }
        }
    }
}
