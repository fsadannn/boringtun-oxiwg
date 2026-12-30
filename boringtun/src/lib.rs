// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The WireGuard protocol core of BoringTun (noise handshake, sessions, timers),
//! trimmed for OxiWG.
//!
//! Fork of <https://github.com/cloudflare/boringtun>; see `FORK.md`.

#![forbid(unsafe_code)]

pub mod noise;

#[cfg(not(feature = "mock-instant"))]
pub(crate) mod sleepyinstant;

/// Re-export of the x25519 types
pub mod x25519 {
    pub use x25519_dalek::{
        EphemeralSecret, PublicKey, ReusableSecret, SharedSecret, StaticSecret,
    };
}
