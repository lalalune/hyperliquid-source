// SPDX-License-Identifier: MIT
//! Connected #115 hold boundary. Compile as ext in place of the ABI fixture.
#![forbid(unsafe_code)]

#[path = "../../node115-base/src/l1_map.rs"]
pub mod l1_map;
#[path = "../../../research/work-items/RE-004-i3908-b3-balance-and-spend-values/harness/l1/src/spot_meta.rs"]
pub mod spot_meta;
use indexmap::{IndexMap, map::Entry};
use l1_map::L1Map;
pub use spot_meta::{SpotMeta, spent_token_and_wei_3c479c0 as spot_token_wei};

#[derive(Default)]
#[repr(C)]
pub struct Balance {
    pub total: u64,
    pub held: u64,
    pub other: u64,
}

#[derive(Default)]
#[repr(C)]
pub struct Account {
    pub balances: L1Map<usize, Balance>,
    pub opaque: [u64; 6],
}

#[repr(C)]
pub struct SpotClearinghouse {
    pub head: [u8; 16],
    pub meta: SpotMeta,
    pub opaque: [u8; 0x370 - 0x318],
    pub users: IndexMap<[u8; 20], Account>,
}

impl SpotClearinghouse {
    pub fn account(&self, user: &[u8; 20]) -> Option<&Account> {
        self.users.get(user)
    }
}

// Model only the observed invalid-token tag and out-of-line discard boundary.
#[repr(u16)]
pub enum Error {
    // 112-byte error carrier (RE-010-node115-error-drop-copies).
    // The other payload is opaque and never constructed on this path.
    Other([u64; 13]) = 0,
    InvalidToken = 0xfa,
}

#[inline(never)]
fn discard(e: &mut Error) {
    std::hint::black_box(e);
}

#[inline(never)]
pub fn spot_hold_raise(
    sc: &mut SpotClearinghouse,
    user: &[u8; 20],
    token: usize,
    wei: u64,
) -> bool {
    if token >= sc.meta.token_infos.len() {
        discard(&mut Error::InvalidToken);
        return false;
    }
    if wei == 0 {
        return true;
    }
    let Entry::Occupied(mut account) = sc.users.entry(*user) else {
        return false;
    };
    let row = or_default(balance_entry(&mut account.get_mut().balances, token));
    if let Some(next) = checked_hold(row, wei) {
        row.held = next;
        true
    } else {
        false
    }
}

#[inline(never)]
fn balance_entry(
    map: &mut L1Map<usize, Balance>,
    token: usize,
) -> l1_map::Entry<'_, usize, Balance> {
    map.entry(token)
}

#[inline(never)]
fn or_default(entry: l1_map::Entry<'_, usize, Balance>) -> &mut Balance {
    entry.or_default()
}

fn checked_hold(row: &Balance, wei: u64) -> Option<u64> {
    row.held.checked_add(wei).filter(|v| *v <= row.total)
}
