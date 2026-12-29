//! Core library for AccountSweep.
//!
//! The tool does all deterministic work (grouping, classification, state);
//! the agent only relays questions, reads through its connectors and acts in
//! the browser. See `SPEC.md` §0 and §5.

pub mod audit;
pub mod classify;
pub mod error;
pub mod flow;
pub mod gmail_auth;
pub mod gmail_scan;
pub mod hibp;
pub mod ingest;
pub mod model;
pub mod net;
pub mod news;
pub mod output;
pub mod pages;
pub mod recipes;
pub mod recommend;
pub mod report;
pub mod review;
pub mod rules;
pub mod schemas;
pub mod secrets;
pub mod store;

pub use error::{Error, Result};

/// Version of this crate, shared by the whole workspace.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
