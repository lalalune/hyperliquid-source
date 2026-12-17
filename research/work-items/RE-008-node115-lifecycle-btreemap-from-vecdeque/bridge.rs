// SPDX-License-Identifier: MIT
//! RE-008 node #115: upstream crate for the BTreeMap<K, V>::from_iter(VecDeque<(K, V)>) probe.
//!
//! It defines the layout-equivalent K and V and instantiates the same from_iter generic, so that the
//! downstream crate links to its #[inline(never)] driftsort_main instance (a GOT call in #115) while it
//! instantiates from_iter itself. Built as an ordinary opt-level=3 rlib without -Zshare-generics.
#![allow(dead_code)]

/// 20-byte key (address-like), align 1.
pub type K = [u8; 20];

/// 28-byte, 4-aligned value: 24 bytes, then a bool (the niche used by Option<(K, V)>), then three bytes.
#[repr(C)]
pub struct V {
    pub a: u32,
    pub a2: u32,
    pub a3: u32,
    pub a4: u32,
    pub a5: u32,
    pub a6: u32,
    pub b: bool,
    pub c: u8,
    pub d: u8,
    pub e: u8,
}

/// Upstream user of the same monomorph; its driftsort_main instance is reused downstream.
#[inline(never)]
pub fn up(v: std::collections::VecDeque<(K, V)>) -> std::collections::BTreeMap<K, V> {
    v.into_iter().collect()
}
