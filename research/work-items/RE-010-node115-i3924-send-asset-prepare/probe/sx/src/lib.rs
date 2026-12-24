#![forbid(unsafe_code)]
#![allow(dead_code)]
//! RE-010 #3924. Layout stand-ins and the callee boundaries of the AgentSendAsset preparation.
//! Names are inferred. Only sizes, offsets, tags and call signatures are taken from #115.

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct User(pub [u8; 20]);

/// 112 bytes, u16 tag; tag 0x1a2 is the `Ok` niche of `Result<_, Error>` returned by the callees.
#[repr(u16)]
pub enum Error {
    Pad([u128; 6]) = 0,
    Msg(String) = 1,
    List(Vec<String>) = 2,
    BadAddress = 0xbb,
    UnknownToken(String) = 0x107,
    Disabled = 0x108,
    TooLong = 0x158,
    Last = 0x1a1,
}

/// 184 bytes; the caller entries (RE-010-node115-agent-send-asset-entries) read the same offsets.
pub struct Order {
    pub flag: Option<User>,
    pub user: User,
    pub sides: Sides,
    pub extra: Extra,
}
pub struct Sides {
    pub a: Option<usize>,
    pub b: Option<usize>,
    pub index: usize,
    pub amount: u64,
}
/// Only the entry at +0x20 is called (with `&data`, `a`, `b`).
#[repr(C)]
pub struct Cleanup {
    pub pad: [usize; 4],
    pub finish: fn(&mut [u64; 8], u64, u64),
}
#[repr(C)]
pub struct Guard {
    pub table: &'static Cleanup,
    pub a: u64,
    pub b: u64,
    pub data: [u64; 8],
}
impl Drop for Guard {
    fn drop(&mut self) {
        (self.table.finish)(&mut self.data, self.a, self.b);
    }
}
pub type Extra = Option<Guard>;
pub struct Texts<'a>(pub [&'a String; 6]);

pub struct Meta(pub [u64; 8]);
pub struct Dexes(pub [u64; 8]);

/// Boundaries of other crates in the node (GOT slots). Bodies are not modelled. They do not
/// capture their result slot, so the preparation's guard drop stays a tail call as in #115.
pub mod ext {
    use crate::*;
    use std::hint::black_box as b;

    /// GOT 0x64e0b88 -> 0x150d640; the error is an `anyhow::Error`.
    #[inline(never)]
    pub fn parse_address(s: &str) -> anyhow::Result<User> {
        if b(s).len() == 3 {
            anyhow::bail!("bad")
        }
        Ok(b(User([0; 20])))
    }
    /// GOT 0x64e50f8 -> 0x46dbba0; (name pointer, length, &state+0x90) -> Option<usize>.
    #[inline(never)]
    pub fn token_index(s: &str, m: &Meta) -> Option<usize> {
        b((s, m as *const _ as usize));
        b(Some(1))
    }
    /// GOT 0x64e7b78 -> 0x3c4a730; (out, &state+0x90, token, &String).
    #[inline(never)]
    pub fn amount(m: &Meta, token: usize, text: &String) -> Result<u64, Error> {
        if b((m as *const _ as usize, token, text.len())).2 == 7 {
            return Err(Error::TooLong);
        }
        Ok(b(0))
    }
    /// GOT 0x64e5100 -> 0x446ad60; (out, &state+0x7c0, pointer, length), "spot" gives None.
    #[inline(never)]
    pub fn dex(d: &Dexes, s: &str) -> Result<Option<usize>, Error> {
        if b((d as *const _ as usize, s.len())).1 == 7 {
            return Err(Error::TooLong);
        }
        Ok(b(None))
    }
    pub fn anchor() {
        b(parse_address as fn(&str) -> anyhow::Result<User>);
        b(token_index as fn(&str, &Meta) -> Option<usize>);
        b(amount as fn(&Meta, usize, &String) -> Result<u64, Error>);
        b(dex as fn(&Dexes, &str) -> Result<Option<usize>, Error>);
    }
}
