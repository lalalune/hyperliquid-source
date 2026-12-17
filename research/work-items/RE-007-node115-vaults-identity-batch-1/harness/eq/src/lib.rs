#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Vault equity including child vaults (`0x44aad40`, lead `l1/src/vault/mod.rs`).
//!
//! This crate is separate only because the match needs a different number of
//! codegen units: that decides whether std's B-tree iterator helpers are inlined
//! before or after ThinLTO, and so where one small block is placed.
use hl_i3925_b1_base::report_overflow;
use std::{collections::BTreeSet, hint::black_box, panic::Location};

/// 20-byte account address.
pub type User = [u8; 20];

/// Argument bundle for the per-vault amount. Its layout is not modelled.
pub struct AmountContext([u64; 3]);

impl AmountContext {
    /// ABI boundary for `0x44a9430`; the body is a stub and is not compared.
    #[inline(never)]
    pub(crate) fn vault_amount(&self, vault: &User) -> i64 {
        if black_box(false) {
            panic!();
        }
        black_box((self, vault));
        black_box(0)
    }
}

#[repr(u32)]
pub enum Relationship {
    Normal = 0,
    Child { parent: User } = 1,
    Parent { children: BTreeSet<User> } = 2,
}

/// Vault fields read here: relationship at +0x00 and address at +0x8c.
#[repr(C)]
pub struct Vault {
    relationship: Relationship,
    unread: [u8; 0x6c],
    address: User,
}

/// Checked addition that reports an overflow and then saturates.
#[track_caller]
fn saturating_add(a: i64, b: i64) -> i64 {
    match a.checked_add(b) {
        Some(sum) => sum,
        None => {
            report_overflow(0, Location::caller());
            a.saturating_add(b)
        }
    }
}

impl Vault {
    /// `0x44aad40..0x44ab017`: this vault's amount plus that of every child.
    #[inline(never)]
    pub fn equity(&self, context: &AmountContext) -> i64 {
        let mut total = context.vault_amount(&self.address);
        if let Relationship::Parent { children } = &self.relationship {
            for child in children.iter() {
                let child = *child;
                total = saturating_add(total, context.vault_amount(&child));
            }
        }
        total
    }
}

pub fn anchor() {
    black_box(Vault::equity as fn(&Vault, &AmountContext) -> i64);
}
