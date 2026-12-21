// SPDX-License-Identifier: Apache-2.0

//! OwO Print v2 (`owo-printd`): LAN-only Bambu Lab H2C core domain, safety, credentials,
//! MQTT/FTPS/RTSPS protocol stack, headless slicer, 3MF inspector, Vortek planner, and
//! color-to-AMS tray matcher.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod bambu;
pub mod core;
pub mod slicer;

pub use core::*;
