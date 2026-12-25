// SPDX-License-Identifier: MIT
//! Per-user rows of the state.
use crate::state::User;
use indexmap::IndexMap;
use std::hint::black_box;

#[derive(Default)]
#[repr(C)]
pub struct Row { pub head: [u64; 7], pub flags: [u8; 8], pub names: Vec<String>, pub inner: IndexMap<User, u64> }
#[repr(C)]
pub struct Rows(pub IndexMap<User, Row>);

impl Rows {
    pub fn row_mut(&mut self, user: User) -> &mut Row { self.0.entry(user).or_default() }
}

// Further users of the map functions; they keep them out of line (a build device).
#[inline(never)]
fn get(rows: &Rows, user: &User) -> Option<u64> { rows.0.get(user).map(|row| row.head[0]) }
#[inline(never)]
fn contains(rows: &Rows, user: &User) -> bool { rows.0.contains_key(user) }
#[inline(never)]
fn entry(rows: &mut Rows, user: User) { rows.0.entry(user).or_default().head[1] = 1; }

#[inline(never)]
pub fn keep() {
    black_box(Rows::row_mut as fn(&mut Rows, User) -> &mut Row);
    black_box(get as fn(&Rows, &User) -> _);
    black_box(contains as fn(&Rows, &User) -> _);
    black_box(entry as fn(&mut Rows, _));
}
