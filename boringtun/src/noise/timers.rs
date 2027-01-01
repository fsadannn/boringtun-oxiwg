// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::errors::WireGuardError;
use crate::noise::session::REKEY_AFTER_MESSAGES;
use crate::noise::{Tunn, TunnResult, N_SESSIONS};
use std::ops::{Index, IndexMut};

use std::time::Duration;

#[cfg(feature = "mock-instant")]
use mock_instant::Instant;

#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;

// Some constants, represent time in seconds
// https://www.wireguard.com/papers/wireguard.pdf#page=14
pub(crate) const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
/// A session is of no use this long after its handshake.
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
pub(crate) const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest random delay added to REKEY_TIMEOUT, in milliseconds
pub(crate) const MAX_JITTER_MS: u32 = 333;
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Oldest initiation whose response is still accepted
pub(crate) const RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);
const COOKIE_EXPIRATION_TIME: Duration = Duration::from_secs(120);

#[derive(Debug)]
pub enum TimerName {
    /// Current time, updated each call to `update_timers`
    TimeCurrent,
    /// Time when last handshake was completed
    TimeSessionEstablished,
    /// Time the last attempt for a new handshake began
    TimeLastHandshakeStarted,
    /// Time we last received and authenticated a packet
    TimeLastPacketReceived,
    /// Time we last send a packet
    TimeLastPacketSent,
    /// Time we last received and authenticated a DATA packet
    TimeLastDataPacketReceived,
    /// Time we last send a DATA packet
    TimeLastDataPacketSent,
    /// Time we last received a cookie
    TimeCookieReceived,
    Top,
}

use self::TimerName::*;

#[derive(Debug)]
pub struct Timers {
    /// Is the owner of the timer the initiator or the responder for the last handshake?
    is_initiator: bool,
    /// Start time of the tunnel
    time_started: Instant,
    timers: [Duration; TimerName::Top as usize],
    pub(super) session_timers: [Duration; super::N_SESSIONS],
    /// When we received data that nothing we sent has answered yet
    want_keepalive: Option<Duration>,
    /// When we sent data that nothing we received has answered yet
    want_handshake: Option<Duration>,
    /// Start a handshake at the next timer call, unless there is another one before
    pub(super) handshake_due: bool,
    persistent_keepalive: usize,
    /// Whether TimeLastPacketSent means anything yet
    has_sent: bool,
    /// Should this timer call reset rr function (if not a shared rr instance)
    pub(super) should_reset_rr: bool,
    /// See `Tunn::authentic_messages`
    pub(super) authentic_messages: u64,
    /// See `Tunn::unanswered_since`. Not the `Instant` of the other timers, which goes on while the
    /// system is asleep
    pub(super) unanswered_since: Option<std::time::Instant>,
}

impl Timers {
    pub(super) fn new(persistent_keepalive: Option<u16>, reset_rr: bool) -> Timers {
        Timers {
            is_initiator: false,
            time_started: Instant::now(),
            timers: Default::default(),
            session_timers: Default::default(),
            want_keepalive: Default::default(),
            want_handshake: Default::default(),
            handshake_due: false,
            persistent_keepalive: usize::from(persistent_keepalive.unwrap_or(0)),
            has_sent: false,
            should_reset_rr: reset_rr,
            authentic_messages: 0,
            unanswered_since: None,
        }
    }

    /// Whether the handshake in progress began more than REKEY_ATTEMPT_TIME ago.
    pub(super) fn attempt_is_over(&self) -> bool {
        self[TimeCurrent] - self[TimeLastHandshakeStarted] >= REKEY_ATTEMPT_TIME
    }

    /// Brings the current time up to date between calls to `update_timers`.
    pub(super) fn refresh(&mut self) {
        self[TimeCurrent] = Instant::now().duration_since(self.time_started);
    }

    fn is_initiator(&self) -> bool {
        self.is_initiator
    }

    // We don't really clear the timers, but we set them to the current time to
    // so the reference time frame is the same
    pub(super) fn clear(&mut self) {
        let now = Instant::now().duration_since(self.time_started);
        for t in &mut self.timers[..] {
            *t = now;
        }
        self.want_handshake = None;
        self.handshake_due = false;
        self.want_keepalive = None;
        self.has_sent = true;
    }

    /// Whether the persistent keepalive has to be sent: its interval went by without sending
    /// anything, or nothing was sent ever. What we receive doesn't count, because some NATs only
    /// keep a mapping alive for outgoing packets.
    fn persistent_keepalive_due(&self, now: Duration) -> bool {
        let interval = Duration::from_secs(self.persistent_keepalive as _);
        self.persistent_keepalive > 0
            && (!self.has_sent || now.saturating_sub(self[TimeLastPacketSent]) >= interval)
    }
}

impl Index<TimerName> for Timers {
    type Output = Duration;
    fn index(&self, index: TimerName) -> &Duration {
        &self.timers[index as usize]
    }
}

impl IndexMut<TimerName> for Timers {
    fn index_mut(&mut self, index: TimerName) -> &mut Duration {
        &mut self.timers[index as usize]
    }
}

impl Tunn {
    pub(super) fn timer_tick(&mut self, timer_name: TimerName) {
        match timer_name {
            TimeLastPacketReceived => {
                self.timers.want_handshake = None;
                self.timers.authentic_messages += 1;
                self.timers.unanswered_since = None;
            }
            TimeLastPacketSent => {
                self.timers.want_keepalive = None;
                self.timers.has_sent = true;
            }
            TimeLastHandshakeStarted | TimeSessionEstablished => {
                self.timers.handshake_due = false;
            }
            // A wait starts at its first packet and later ones don't extend it. The clock is read
            // here because the last timer call may be long ago (a phone that was asleep), and a
            // wait counted from there would be over at once.
            TimeLastDataPacketSent if self.timers.want_handshake.is_none() => {
                self.timers.refresh();
                let now = self.timers[TimeCurrent];
                self.timers.want_handshake = Some(now);
                self.timers[TimeLastPacketSent] = now;
            }
            TimeLastDataPacketReceived if self.timers.want_keepalive.is_none() => {
                self.timers.refresh();
                let now = self.timers[TimeCurrent];
                self.timers.want_keepalive = Some(now);
                self.timers[TimeLastPacketReceived] = now;
            }
            _ => {}
        }

        let time = self.timers[TimeCurrent];
        self.timers[timer_name] = time;
    }

    pub(super) fn timer_tick_session_established(
        &mut self,
        is_initiator: bool,
        session_slot: usize,
    ) {
        self.timer_tick(TimeSessionEstablished);
        self.timers.session_timers[session_slot] = self.timers[TimeCurrent];
        self.timers.is_initiator = is_initiator;
    }

    // We don't really clear the timers, but we set them to the current time to
    // so the reference time frame is the same
    fn clear_all(&mut self) {
        for session in &mut self.sessions {
            *session = None;
        }

        self.packet_queue.clear();

        self.timers.clear();
    }

    fn update_session_timers(&mut self, time_now: Duration) {
        let timers = &mut self.timers;

        for (i, t) in timers.session_timers.iter_mut().enumerate() {
            if time_now - *t > REJECT_AFTER_TIME {
                if let Some(session) = self.sessions[i].take() {
                    tracing::debug!(
                        message = "SESSION_EXPIRED(REJECT_AFTER_TIME)",
                        session = session.receiving_index
                    );
                }
                *t = time_now;
            }
        }
    }

    pub fn update_timers<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        let mut handshake_initiation_required = false;
        let mut keepalive_required = false;

        let time = Instant::now();

        if self.timers.should_reset_rr {
            self.rate_limiter.reset_count();
        }

        // All the times are counted from tunnel initiation, for efficiency our timers are rounded
        // to a second, as there is no real benefit to having highly accurate timers.
        let now = time.duration_since(self.timers.time_started);
        self.timers[TimeCurrent] = now;

        self.update_session_timers(now);
        self.handshake.drop_stale_previous();

        // Load timers only once:
        let session_established = self.timers[TimeSessionEstablished];
        let handshake_started = self.timers[TimeLastHandshakeStarted];
        let data_packet_received = self.timers[TimeLastDataPacketReceived];
        let data_packet_sent = self.timers[TimeLastDataPacketSent];
        let waited = |since: Option<Duration>, limit: Duration| {
            since.is_some_and(|since| now.saturating_sub(since) >= limit)
        };

        {
            if self.handshake.is_expired() {
                // Giving up on a handshake doesn't stop the persistent
                // keepalive: when it is next due it starts a new round of attempts, so
                // the tunnel recovers without waiting for a packet to send.
                if self.timers.persistent_keepalive_due(now) {
                    tracing::debug!("HANDSHAKE(PERSISTENT_KEEPALIVE)");
                    return self.format_handshake_initiation(dst, false);
                }
                return TunnResult::Err(WireGuardError::ConnectionExpired);
            }

            // Clear cookie after COOKIE_EXPIRATION_TIME
            if self.handshake.has_cookie()
                && now - self.timers[TimeCookieReceived] >= COOKIE_EXPIRATION_TIME
            {
                self.handshake.clear_cookie();
            }

            // All ephemeral private keys and symmetric session keys are zeroed out after
            // (REJECT_AFTER_TIME * 3) ms if no new keys have been exchanged.
            if now - session_established >= REJECT_AFTER_TIME * 3 {
                tracing::error!("CONNECTION_EXPIRED(REJECT_AFTER_TIME * 3)");
                self.handshake.set_expired();
                self.clear_all();
                return TunnResult::Err(WireGuardError::ConnectionExpired);
            }

            if let Some((time_init_sent, retry_jitter)) = self.handshake.timer() {
                // Handshake Initiation Retransmission
                if now - handshake_started >= REKEY_ATTEMPT_TIME {
                    // After REKEY_ATTEMPT_TIME ms of trying to initiate a new handshake,
                    // the retries give up and cease, and clear all existing packets queued
                    // up to be sent. If a packet is explicitly queued up to be sent, then
                    // this timer is reset.
                    tracing::error!("CONNECTION_EXPIRED(REKEY_ATTEMPT_TIME)");
                    self.handshake.set_expired();
                    self.clear_all();
                    return TunnResult::Err(WireGuardError::ConnectionExpired);
                }

                if time_init_sent.elapsed() >= REKEY_TIMEOUT + retry_jitter {
                    // We avoid using `time` here, because it can be earlier than `time_init_sent`.
                    // Once `checked_duration_since` is stable we can use that.
                    // A handshake initiation is retried after REKEY_TIMEOUT + jitter ms,
                    // if a response has not been received, where jitter is some random
                    // value between 0 and 333 ms.
                    tracing::warn!("HANDSHAKE(REKEY_TIMEOUT)");
                    handshake_initiation_required = true;
                }
            } else {
                // Like wireguard-go, either side starts a new handshake once the current
                // session has sent REKEY_AFTER_MESSAGES packets, long before the nonce
                // budget (REJECT_AFTER_MESSAGES) runs out.
                if self.sessions[self.current % N_SESSIONS]
                    .as_ref()
                    .is_some_and(|s| s.sending_counter() >= REKEY_AFTER_MESSAGES)
                {
                    tracing::debug!("HANDSHAKE(REKEY_AFTER_MESSAGES)");
                    handshake_initiation_required = true;
                }

                if self.timers.handshake_due {
                    tracing::debug!("HANDSHAKE(sessions dropped)");
                    handshake_initiation_required = true;
                }

                if self.timers.is_initiator() {
                    // After sending a packet, if the sender was the original initiator
                    // of the handshake and if the current session key is REKEY_AFTER_TIME
                    // ms old, we initiate a new handshake. If the sender was the original
                    // responder of the handshake, it does not re-initiate a new handshake
                    // after REKEY_AFTER_TIME ms like the original initiator does.
                    // The age is the one at the time of the packet: data sent early in the
                    // session is no reason to renew it once the tunnel is idle.
                    if data_packet_sent.saturating_sub(session_established) >= REKEY_AFTER_TIME {
                        tracing::debug!("HANDSHAKE(REKEY_AFTER_TIME (on send))");
                        handshake_initiation_required = true;
                    }

                    // After receiving a packet, if the receiver was the original initiator
                    // of the handshake and if the current session key is REJECT_AFTER_TIME
                    // - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT ms old, we initiate a new
                    // handshake.
                    if data_packet_received.saturating_sub(session_established)
                        >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT
                    {
                        tracing::warn!(
                            "HANDSHAKE(REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - \
                        REKEY_TIMEOUT \
                        (on receive))"
                        );
                        handshake_initiation_required = true;
                    }
                }

                // If we have sent a packet to a given peer but have not received a
                // packet after from that peer for (KEEPALIVE + REKEY_TIMEOUT) ms,
                // we initiate a new handshake.
                if waited(
                    self.timers.want_handshake,
                    KEEPALIVE_TIMEOUT + REKEY_TIMEOUT,
                ) {
                    self.timers.want_handshake = None;
                    tracing::warn!("HANDSHAKE(KEEPALIVE + REKEY_TIMEOUT)");
                    handshake_initiation_required = true;
                }

                if !handshake_initiation_required {
                    // If a packet has been received from a given peer, but we have not sent one back
                    // to the given peer in KEEPALIVE ms, we send an empty packet.
                    if waited(self.timers.want_keepalive, KEEPALIVE_TIMEOUT) {
                        self.timers.want_keepalive = None;
                        tracing::debug!("KEEPALIVE(KEEPALIVE_TIMEOUT)");
                        keepalive_required = true;
                    }

                    // Persistent KEEPALIVE
                    if self.timers.persistent_keepalive_due(now) {
                        tracing::debug!("KEEPALIVE(PERSISTENT_KEEPALIVE)");
                        keepalive_required = true;
                    }

                    // A keepalive is a packet too, so REKEY_AFTER_TIME applies to it: an idle
                    // tunnel gets a new session before the old one is of no use. The handshake
                    // takes the keepalive's place, and ends with one.
                    if keepalive_required
                        && self.timers.is_initiator()
                        && now - session_established >= REKEY_AFTER_TIME
                    {
                        tracing::debug!("HANDSHAKE(REKEY_AFTER_TIME (on keepalive))");
                        handshake_initiation_required = true;
                    }
                }
            }
        }

        if handshake_initiation_required {
            return self.format_handshake_initiation(dst, true);
        }

        if keepalive_required {
            return self.encapsulate(&[], dst);
        }

        // Packets that were waiting for a session usually leave when the handshake ends; this
        // is for those that didn't (the peer confirmed it with data instead of a keepalive).
        self.send_queued_packet(dst)
    }

    pub fn time_since_last_handshake(&self) -> Option<Duration> {
        let current_session = self.current;
        if self.sessions[current_session % super::N_SESSIONS].is_some() {
            let duration_since_tun_start = Instant::now().duration_since(self.timers.time_started);
            let duration_since_session_established = self.timers[TimeSessionEstablished];

            Some(duration_since_tun_start - duration_since_session_established)
        } else {
            None
        }
    }

    /// Time since we last received a packet.
    pub fn time_since_last_received(&self) -> Option<Duration> {
        let current_session = self.current;
        if self.sessions[current_session % super::N_SESSIONS].is_some() {
            let duration_since_tun_start = Instant::now().duration_since(self.timers.time_started);
            let duration_since_last_packet = self.timers[TimeLastPacketReceived];

            Some(duration_since_tun_start - duration_since_last_packet)
        } else {
            None
        }
    }

    pub fn persistent_keepalive(&self) -> Option<u16> {
        let keepalive = self.timers.persistent_keepalive;

        if keepalive > 0 {
            Some(keepalive as u16)
        } else {
            None
        }
    }
}
