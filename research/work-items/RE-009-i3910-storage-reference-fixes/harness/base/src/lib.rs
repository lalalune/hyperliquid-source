#![forbid(unsafe_code)]
//! Stand-in for the part of the base crate around base::fu and base::shell. All names are inferred.
pub mod build_mode;
pub mod fu;
pub mod limited;
pub mod shell;
pub mod static_config;
pub mod word;
