//! The part of the exchange state that the function uses. `GAP` is the space that differs between the two state layouts.
use crate::books::Book;
use l1err::L1Error;
use meta::{SpotClearinghouse, User};
use std::hint::black_box;

#[derive(Clone, Copy)]
#[repr(C, packed(4))]
pub struct Time(pub u64, pub u32);

/// Account class. The ordering is derived: with plain integers the compiler tests the two conditions of the gate in the other order.
#[derive(Clone, Copy, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Class {
    C0,
    C1,
    C2,
    C3,
    C4,
}
#[repr(C)]
pub struct UserInfo {
    pub a: u64,
    pub n_cancels: u64,
    pub b: [u64; 4],
    pub last_cancel: Time,
    pub class: Class,
}

/// Stand-in for the index map of the users. Only the shape of the calls matters.
#[repr(C)]
pub struct UserInfos {
    rows: Vec<(User, UserInfo)>,
    index: [u64; 6],
}
pub struct Entry<'a> {
    map: &'a mut UserInfos,
    hash: u64,
    user: User,
    found: Option<usize>,
}
impl UserInfos {
    #[inline(never)]
    pub fn entry(&mut self, mut user: User) -> Entry<'_> {
        black_box(&mut user);
        let found = black_box(None);
        Entry { map: self, hash: 7, user, found }
    }
}
impl<'a> Entry<'a> {
    #[inline(never)]
    pub fn or_default(self) -> &'a mut UserInfo {
        black_box(&self);
        let at = self.found.unwrap_or(self.map.rows.len());
        &mut self.map.rows[at].1
    }
}

#[repr(C)]
pub struct State<const GAP: usize> {
    _p0: [u8; 0x60],
    pub time: Time,
    _p1: [u8; 0x14],
    pub spot: SpotClearinghouse,
    _p2: [u8; 0x7b8 - 0xc0],
    pub allow_c4: bool,
    pub allow_all: bool,
    _p3: [u8; 6],
    _gap: [u8; GAP],
    pub users: UserInfos,
    _p4: [u8; 0xa72 - 0x9b0],
    pub cancel_uncovered: bool,
    _p5: [u8; 0x3065],
    pub books: Vec<Book>,
}
const _: () = {
    use std::mem::offset_of as at;
    type Short = State<0x1a8>;
    type Long = State<0xd18>;
    assert!(at!(UserInfo, n_cancels) == 8 && at!(UserInfo, last_cancel) == 0x30 && at!(UserInfo, class) == 0x3c);
    assert!(at!(Short, time) == 0x60 && at!(Short, spot) == 0x80 && at!(Short, allow_c4) == 0x7b8 && at!(Short, allow_all) == 0x7b9);
    assert!(at!(Short, users) == 0x968 && at!(Short, cancel_uncovered) == 0xa72 && at!(Short, books) == 0x3ad8);
    assert!(at!(Long, users) == 0x14d8 && at!(Long, cancel_uncovered) == 0x15e2 && at!(Long, books) == 0x4648);
};

impl<const GAP: usize> State<GAP> {
    /// 0x2a8a770 and its copies: the row of a user, or a shared default.
    #[inline(never)]
    pub fn user_info(&self, user: &User) -> &UserInfo {
        black_box(user);
        self.users.rows.get(black_box(0)).map(|r| &r.1).unwrap()
    }
    /// 0x2c31ae0 and its copies.
    #[inline(never)]
    pub fn cancel_spot(&mut self, spot: usize, oid: u64, mut user: User, reason: u8) -> Result<(), L1Error> {
        black_box((&mut *self, spot, oid, &mut user, reason));
        black_box(Ok(()))
    }
}
