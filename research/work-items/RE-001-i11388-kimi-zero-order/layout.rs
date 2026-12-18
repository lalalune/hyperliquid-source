// SPDX-License-Identifier: MIT
//! Compile-time layout metadata only; this probe is never executed.
use std::mem::{align_of, needs_drop, size_of};
use std::net::SocketAddr;

const _: () = {
    assert!(size_of::<SocketAddr>() == 32);
    assert!(align_of::<SocketAddr>() == 4);
    assert!(!needs_drop::<SocketAddr>());
    assert!(size_of::<Option<(u64, u64, u64)>>() == 32);
    assert!(align_of::<Option<(u64, u64, u64)>>() == 8);
    assert!(!needs_drop::<Option<(u64, u64, u64)>>());
};
