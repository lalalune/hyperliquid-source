//! Handler that sets two options on the record of a named user, which the caller must own.
#![allow(dead_code)]
mod types;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as b;
use types::*;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Record {
    p0: [u64; 17],
    p1: u32,
    user: User,
    owner: User,
    p2: u8,
    first: bool,
    second: bool,
}
#[repr(C)]
pub struct State {
    p0: [u8; 0xa18 + LONGER],
    pub records: Map<User, Record>,
}
#[repr(C)]
pub struct Request {
    pub first: Option<bool>,
    pub second: Option<bool>,
    pub user: User,
}

const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(Record, user) == 0x8c && at!(Record, owner) == 0xa0 && at!(Record, first) == 0xb5);
    assert!(size_of::<(User, Record)>() == 0xd0 && at!(State, records) == 0xa18 + LONGER);
    assert!(size_of::<Request>() == 22 && size_of::<Check>() == 112);
};

impl Record {
    #[inline]
    fn user(&self) -> User {
        self.user
    }
    #[inline]
    fn set(&mut self, user: User, first: Option<bool>, second: Option<bool>) {
        if user == self.user() {
            if let Some(v) = first {
                self.first = v;
            }
            if let Some(v) = second {
                self.second = v;
            }
        }
    }
}

pub fn set_options(s: &mut State, caller: &User, v: &Request) -> Check {
    let Some(record) = s.records.get_mut(&v.user) else {
        return Err(Error::Unknown(v.user));
    };
    if record.owner != *caller {
        return Err(Error::Owner);
    }
    record.set(v.user, v.first, v.second);
    Ok(())
}

/// Other instances of the std search code, so that each keeps its own codegen unit.
mod others {
    use super::*;
    #[inline(never)]
    pub fn has<const N: usize>(t: &mut BTreeMap<[u8; N], [u16; N]>, k: &[u8; N]) -> bool { t.get_mut(k).is_some() }
    #[inline(never)]
    pub fn find(t: &VecDeque<(User, Record)>, k: &User) -> bool { t.binary_search_by(|(a, _)| a.cmp(k)).is_ok() }
    #[inline(never)]
    pub fn find_back(t: &VecDeque<(User, Record)>, k: &User) -> bool { t.binary_search_by(|(a, _)| k.cmp(a)).is_ok() }
}
macro_rules! instances { ($($n:literal)*) => { $( b(others::has::<$n> as *const ()); )* } }

fn main() {
    b(set_options as *const ());
    b((others::find as *const (), others::find_back as *const ()));
    instances!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 21 22 23 24 25 26 27 28 29 30);
}
