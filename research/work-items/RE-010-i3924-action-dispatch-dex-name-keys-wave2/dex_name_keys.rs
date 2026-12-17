//! Clean-room #115 reconstruction of 2 previously uncompared first-party
//! `action-dispatch` (`#3924`) dex-name admission-key selector FDEs:
//! - `0x5349d90..0x5349eb3` (291 B, `OFF = 0x7c0`, called by `0x4e10080`)
//! - `0x5349ec0..0x5349fe3` (291 B, `OFF = 0x1330`, called by `0x4e0fd10`)
//!
//! Target binary: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//! Zero external crates; `#![forbid(unsafe_code)]`; deterministic under pinned
//! `rustc 1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1`.

#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::hint::black_box;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Market {
    Perp(usize),
    Spot(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdmissionKey {
    Dex(usize),
    Market(Market),
    Token(usize),
    Outcome,
    Explicit(bool),
}

#[repr(u16)]
#[derive(Debug)]
pub enum DispatchError<'a> {
    First = 0,
    UnknownToken = 0x00fa,
    NameTooLong(&'a String) = 0x0158,
    Other([u128; 6]) = 417,
}

#[repr(C)]
pub struct DexRegistryCtx<const OFF: usize> {
    pub prefix: [u8; OFF],
    pub dex_table: usize,
}

#[repr(C)]
pub struct DexEntry {
    pub prefix: [u8; 0x50],
    pub dex_id: usize,
}

#[inline(never)]
pub fn lookup_dex_entry<'a>(table: &'a usize, name: &str) -> Result<&'a DexEntry, DispatchError<'a>> {
    black_box((table, name));
    Err(DispatchError::UnknownToken)
}

#[inline(never)]
fn btree_insert(set: &mut BTreeSet<AdmissionKey>, key: AdmissionKey) -> bool {
    set.insert(key)
}

#[inline(always)]
fn reached(len: usize, first_rejected: usize) -> bool {
    len.min(first_rejected) == first_rejected
}

#[inline(never)]
pub fn dex_name_key_7c0<'a>(
    name: &'a String,
    ctx: &'a DexRegistryCtx<0x7c0>,
) -> Result<BTreeSet<AdmissionKey>, DispatchError<'a>> {
    if reached(name.len(), 101) {
        return Err(DispatchError::NameTooLong(name));
    }
    let val = lookup_dex_entry(&ctx.dex_table, name.as_str())?.dex_id;
    let mut set = BTreeSet::new();
    btree_insert(&mut set, AdmissionKey::Dex(val));
    Ok(set)
}

#[inline(never)]
pub fn dex_name_key_1330<'a>(
    name: &'a String,
    ctx: &'a DexRegistryCtx<0x1330>,
) -> Result<BTreeSet<AdmissionKey>, DispatchError<'a>> {
    if reached(name.len(), 101) {
        return Err(DispatchError::NameTooLong(name));
    }
    let val = lookup_dex_entry(&ctx.dex_table, name.as_str())?.dex_id;
    let mut set = BTreeSet::new();
    btree_insert(&mut set, AdmissionKey::Dex(val));
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_names_over_100_bytes_with_tag_0x158() {
        let ctx = DexRegistryCtx::<0x7c0> {
            prefix: [0u8; 0x7c0],
            dex_table: 0,
        };
        let long_name = "a".repeat(101);
        match dex_name_key_7c0(&long_name, &ctx) {
            Err(DispatchError::NameTooLong(ptr)) => assert!(std::ptr::eq(ptr, &long_name)),
            other => panic!("expected NameTooLong, got {other:?}"),
        }
        let max_ok = "b".repeat(100);
        assert!(matches!(
            dex_name_key_7c0(&max_ok, &ctx),
            Err(DispatchError::UnknownToken)
        ));
    }

    #[test]
    fn layout_sizes_and_1330_boundary_match_node115() {
        assert_eq!(std::mem::size_of::<DispatchError<'_>>(), 0x70);
        assert_eq!(std::mem::size_of::<AdmissionKey>(), 16);
        let ctx = DexRegistryCtx::<0x1330> {
            prefix: [0u8; 0x1330],
            dex_table: 0,
        };
        let long_name = "x".repeat(101);
        assert!(matches!(
            dex_name_key_1330(&long_name, &ctx),
            Err(DispatchError::NameTooLong(_))
        ));
    }
}
