#![forbid(unsafe_code)]

//! Velum: zero-dependency, pure-std Rust foundation for Mnema, Atlas, Praxis, and Mem-Harness.

pub mod cli;
pub mod cli_help;
pub mod embed;
pub mod embed_deps;
pub mod ready;
pub mod velum_core;

/// Crate version string from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
