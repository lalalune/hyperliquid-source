#![forbid(unsafe_code)]
//! Per-user rows of running totals.

use std::hint::black_box;

use indexmap::IndexMap;

use crate::qtys::SignedNtl;
use crate::state::User;

#[derive(Default)]
#[repr(C)]
pub struct Row {
    pub head: [u64; 2],
    pub gross: SignedNtl, // +0x10
    pub net: SignedNtl,   // +0x18
    pub pad20: [u64; 3],  // +0x20
    pub pad38: [u8; 6],   // +0x38
    pub flag: bool,       // +0x3e
    pub names: Vec<String>,
    pub inner: IndexMap<User, u64>,
}

#[repr(C)]
pub struct Rows(pub IndexMap<User, Row>);

impl Rows {
    pub fn row_mut(&mut self, user: User) -> &mut Row {
        self.0.entry(user).or_default()
    }
}

#[inline(never)]
pub fn other_get(rows: &Rows, user: &User) -> Option<u64> {
    rows.0.get(user).map(|row| row.head[0])
}

#[inline(never)]
pub fn other_contains(rows: &Rows, user: &User) -> bool {
    rows.0.contains_key(user)
}

#[inline(never)]
pub fn other_entry(rows: &mut Rows, user: User) {
    rows.0.entry(user).or_default().head[1] = 1;
}

#[inline(never)]
pub fn anchor() {
    black_box(Rows::row_mut as fn(&mut Rows, User) -> &mut Row);
    black_box(other_get as fn(&Rows, &User) -> Option<u64>);
    black_box(other_contains as fn(&Rows, &User) -> bool);
    black_box(other_entry as fn(&mut Rows, User));
}
