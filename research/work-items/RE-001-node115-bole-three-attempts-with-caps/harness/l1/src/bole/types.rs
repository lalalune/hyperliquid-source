//! Request and result records. Names are inferred, offsets observed.
use crate::bole::health::Level;
use base::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind { Plain, Special }

#[derive(Clone, Copy)]
pub struct Checks<'a> {
    pub meta: &'a Meta,
    pub level: Level,
    pub target: Level,
    pub skip_user_cap: Kind,
}

pub struct Req<'a> {
    pub address: Address,
    pub token: u64,
    pub borrow: bool,
    pub reduce: bool,
    pub amount: Units,
    pub reserves: &'a Reserves,
    pub checks: Checks<'a>,
}

pub struct Applied {
    pub reserve: Reserve,
    pub user: UserBole,
    pub token: u64,
    pub address: Address,
}

const _: () = {
    assert!(std::mem::size_of::<Req>() == 64);
    assert!(std::mem::offset_of!(Req, borrow) == 0x3c);
    assert!(std::mem::size_of::<Result<(Option<Applied>, Units), Error>>() == 0x110);
};
