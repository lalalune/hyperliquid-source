//! Reuse the digest-specific name lookup, including its Debug implementation.
#![allow(dead_code)]
include!("../RE-001-node115-lock-name/harness.rs");
pub type Key = name::LockIdRef;
