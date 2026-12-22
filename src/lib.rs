// SPDX-License-Identifier: Apache-2.0

//! OwO Print v2 (`owo-printd`): LAN-only Bambu Lab H2C core domain, safety, credentials,
//! MQTT/FTPS/RTSPS protocol stack, headless slicer, 3MF inspector, Vortek planner,
//! color-to-AMS tray matcher, local model library, `OWOR` SHM camera writer, and `owod` v2 daemon.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod bambu;
pub mod core;
pub mod daemon;
pub mod models;
pub mod service;
pub mod shm_camera;
pub mod slicer;

pub use core::*;
