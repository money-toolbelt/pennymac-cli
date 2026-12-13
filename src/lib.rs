//! `pmac` — Pennymac mortgage servicing portal, from the command line.
//!
//! The binary in `main.rs` is a thin clap shell over these modules. They are
//! public so the integration tests can exercise the parsers directly against
//! captured API fixtures, which is where the interesting failure modes live —
//! the portal has no published contract, only JSON responses that can drift.
//!
//! Read-only: nothing here mutates portal state. See [`writes`] for the catalog
//! of what is deliberately left unimplemented.

/// The binary, its config directory and its keychain service (`piekstra.pmac`).
pub const BIN: &str = "pmac";

pub mod account;
pub mod auth;
pub mod client;
pub mod commands;
pub mod config;
pub mod credentials;
pub mod dates;
pub mod parse;
pub mod profiles;
pub mod writes;
