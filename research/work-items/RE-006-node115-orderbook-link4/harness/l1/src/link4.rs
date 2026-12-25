//! Link of four addresses (0x55c1110 / 0x2c51ab0, layout L 0x55c1580): validate, then record in the L1Map at +0x398.
use crate::err::L1Err;
use std::hint::black_box;
use crate::link4map::{Entry, L1Map};

pub const KECCAK_EMPTY: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Act {
    pub version: u64,
    pub a: [u8; 20],
    pub b: [u8; 20],
    pub c: [u8; 20],
    pub d: [u8; 20],
}

#[repr(C)]
pub struct Slot {
    _p: [u8; 0x12c],
    pub owner: Option<[u8; 20]>,
    _q: [u8; 3],
}

pub struct Link {
    pub a: [u8; 20],
    pub b: [u8; 20],
    pub c: [u8; 20],
    pub d: [u8; 20],
    pub done: bool,
    pub m1: L1Map<u64, [u64; 2]>,
    pub n: u64,
    pub m2: L1Map<u64, [u64; 2]>,
}

pub struct Reg(pub [u64; 7]);

#[repr(C)]
pub struct M {
    _p0: [u8; 0xa8],
    pub slots: Vec<Slot>,
    _p1: [u8; 0x398 - 0xc0],
    pub links: L1Map<u64, Link>,
    _p2: [u8; 0x968 - 0x3b8],
    pub reg: Reg,
    _p3: [u8; 0x1108 - 0x9a0],
    pub evm: hl_re006_ob_ext::send::Evm,
}

#[inline(never)]
pub(crate) fn check(ex: &M, mut addr: [u8; 20], second: bool) -> Result<(), L1Err> {
    black_box((&mut addr, second, ex));
    if black_box(addr[0]) == 3 { return Err(L1Err::Msg1(String::from("c"))); }
    Ok(())
}

#[inline(never)]
pub(crate) fn check_l(ex: &ML, mut addr: [u8; 20], second: bool) -> Result<(), L1Err> {
    black_box((&mut addr, second, ex));
    if black_box(addr[0]) == 3 { return Err(L1Err::Msg1(String::from("c"))); }
    Ok(())
}



#[repr(C)]
pub struct ML {
    _p0: [u8; 0xa8],
    pub slots: Vec<Slot>,
    _p1: [u8; 0x398 - 0xc0],
    pub links: L1Map<u64, Link>,
    _p2: [u8; 0x14d8 - 0x3b8],
    pub reg: Reg,
    _p3: [u8; 0x1c78 - 0x1510],
    pub evm: hl_re006_ob_ext::send::Evm,
}

macro_rules! link4_body {
    ($name:ident, $ex:ty, $check:ident) => {
#[inline(never)]
pub fn $name(ex: &mut $ex, act: &Act) -> Result<(), L1Err> {
    let Act { version, a, b, c, d } = *act;
    if version != 0 {
        return Err(L1Err::E101);
    }
    if a == b {
        return Err(L1Err::E166);
    }
    $check(ex, a, false)?;
    $check(ex, b, true)?;
    let slot = ex.slots.first().unwrap();
    let owner = slot.owner.as_ref().ok_or(L1Err::E167)?;
    if d == *owner {
        return Err(L1Err::E168);
    }
    if hl_re006_ob_ext::send::account(&ex.evm, &act.c).code_hash.unwrap_or(KECCAK_EMPTY) != KECCAK_EMPTY {
        return Err(L1Err::E169);
    }
    {
        let k = act.c;
        if crate::link4reg::get_index_of(&ex.reg, &k).is_some() {
            return Err(L1Err::E169);
        }
    }
    match ex.links.entry(0) {
        Entry::Vacant(e) => {
            e.insert(Link {
                a,
                b,
                c,
                d,
                done: false,
                m1: L1Map::default(),
                m2: L1Map::default(),
                n: 0,
            });
        }
        Entry::Occupied(mut e) => {
            let v = e.get_mut();
            if v.d != d {
                return Err(L1Err::E168);
            }
            if v.c != c {
                return Err(L1Err::E169);
            }
            v.a = a;
            v.b = b;
        }
    }
    Ok(())
}

    };
}
pub(crate) use link4_body;
link4_body!(link4, M, check);
