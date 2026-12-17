//! Self-contained, zero-dependency, `#![forbid(unsafe_code)]` embeddable Velum core.
//!
//! All modules inside `velum_core` depend ONLY on `std` and sibling `super::*` modules
//! so this directory can be copied verbatim into standalone sibling crates (`Mnema`,
//! `Atlas`, etc.) and cryptographically verified via `velum embed-check`.

pub mod crypto;
pub mod deflate;
pub mod deflate_ooxml;
pub mod deflate_pdf;
pub mod deflate_zip;
pub mod fence;
pub mod http;
pub mod http_parse;
pub mod json;
pub mod json_parse;
pub mod mcp;
pub mod mcp_dispatch;
pub mod os_tools;
pub mod privacy;
pub mod ssrf;
pub mod toml;
pub mod toml_parse;
pub mod toml_scalar;
pub mod unicode;
