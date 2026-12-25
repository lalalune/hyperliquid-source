// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node #115 `orderbook` FDE `0x242cd80..0x242ce68`
//! (`232 B`): `core::ptr::drop_in_place::<Decision>` for the 0x128-byte-leg
//! orderbook match decision struct, invoked from the unwind cleanup path at
//! `0x23f51d8` inside FDE `0x23f0a80..0x23f5453`.
//!
//! Layout and niche semantics are independently derived from static disassembly
//! of node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//! All type and field names are descriptive stand-ins.

#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::cell::UnsafeCell;
use std::mem::{offset_of, size_of};

pub type User = [u8; 20];
pub type Cloid = Option<[u8; 16]>;
pub type Rows = Vec<[u64; 4]>;

/// Per-leg builder payload (`0x38` bytes); `rows` sits at offset `+0x00`
/// (capacity `+0x00`, pointer `+0x08`, len `+0x10`, stride `32 B` = `shl rsi, 5`).
pub struct Builder {
    pub fee: u64,
    pub user: User,
    pub rows: Rows,
}

/// Two-variant `u64` tag so `Option<Detail>` places its `None` discriminant (`2`)
/// at `+0x00` (`cmp DWORD PTR [...], 2`) while `UnsafeCell` keeps `Option<Rows>`
/// from stealing the `Option` niche.
#[repr(u64)]
pub enum Kind {
    First = 0,
    Second = 1,
}

#[repr(C)]
pub struct Detail {
    pub kind: Kind,
    pub prefix: [u64; 4],
    pub rows: UnsafeCell<Option<Rows>>,
    pub rest: [u64; 9],
}

/// Wide orderbook fill leg (`0x128` bytes):
/// - `+0x00`: `position: Option<i64>` (provides `Option<Fill>` niche `2` at `+0x00`)
/// - `+0x38`: `detail: Option<Detail>` (inner `Option<Rows>` at `+0x60`)
/// - `+0xc0`: `builder: Option<Builder>` (`Rows` at `+0xc0`, dropped before `detail`)
pub struct Leg {
    pub user: User,
    pub position: Option<i64>,
    pub oid: u64,
    #[cfg(not(ctl_narrow_leg))]
    pub extra: Option<[u64; 2]>,
    #[cfg(ctl_narrow_leg)]
    pub extra: Option<u64>,
    pub client: Cloid,
    pub builder: Option<Builder>,
    pub detail: Option<Detail>,
    pub priority: Option<u64>,
}

#[repr(C)]
pub struct Fill {
    pub legs: [Leg; 2],
    pub rest: [u64; 7],
}

/// 26 fieldless variants + 1 `(String, u64)` payload variant; `Option<Reject>`
/// encodes `None` at `0x8000_0000_0000_001b` (the 27th high-bit niche of `String`
/// capacity) and fieldless `Some(Rk)` as `0x8000_0000_0000_0000..=0x8000_0000_0000_001a`.
pub enum Reject {
    R0, R1, R2, R3, R4, R5, R6, R7, R8, R9, R10, R11, R12,
    Message(String, u64),
    R14, R15, R16, R17, R18, R19, R20, R21, R22, R23, R24, R25, R26,
}

/// Outer decision struct (`0x2b8` bytes):
/// - `failed: Option<Reject>` declared first (dropped first!), laid out at `+0x288`
/// - `fill: Option<Fill>` declared second (dropped second!), laid out at `+0x000`
pub struct Decision {
    pub failed: Option<Reject>,
    pub fill: Option<Fill>,
    pub left: u64,
    pub reason: u8,
}

#[cfg(not(ctl_narrow_leg))]
const _: () = {
    assert!(size_of::<Builder>() == 0x38);
    assert!(offset_of!(Builder, rows) == 0x00);
    assert!(size_of::<Detail>() == 0x88);
    assert!(offset_of!(Detail, rows) == 0x28);
    assert!(size_of::<Leg>() == 0x128);
    assert!(offset_of!(Leg, position) == 0x00);
    assert!(offset_of!(Leg, detail) == 0x38);
    assert!(offset_of!(Leg, builder) == 0xc0);
    assert!(size_of::<Fill>() == 0x288);
    assert!(offset_of!(Fill, legs) == 0x00);
    assert!(size_of::<Decision>() == 0x2b8);
    assert!(offset_of!(Decision, fill) == 0x00);
    assert!(offset_of!(Decision, failed) == 0x288);
};

#[inline(never)]
pub fn drop_via_dyn(x: Box<dyn std::any::Any>) {
    drop(x);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_leg(with_builder: bool, with_detail: bool) -> Leg {
        Leg {
            user: [0x11; 20],
            position: Some(-42),
            oid: 99,
            #[cfg(not(ctl_narrow_leg))]
            extra: Some([1, 2]),
            #[cfg(ctl_narrow_leg)]
            extra: Some(1),
            client: Some([0xaa; 16]),
            builder: with_builder.then(|| Builder {
                fee: 5,
                user: [0x22; 20],
                rows: vec![[1, 2, 3, 4], [5, 6, 7, 8]],
            }),
            detail: with_detail.then(|| Detail {
                kind: Kind::Second,
                prefix: [0; 4],
                rows: UnsafeCell::new(Some(vec![[9, 10, 11, 12]])),
                rest: [0; 9],
            }),
            priority: Some(7),
        }
    }

    #[test]
    fn layout_matches_node115_offsets() {
        assert_eq!(size_of::<Leg>(), 0x128);
        assert_eq!(offset_of!(Leg, detail), 0x38);
        assert_eq!(offset_of!(Leg, builder), 0xc0);
        assert_eq!(size_of::<Fill>(), 0x288);
        assert_eq!(offset_of!(Decision, fill), 0x00);
        assert_eq!(offset_of!(Decision, failed), 0x288);
        assert_eq!(size_of::<Decision>(), 0x2b8);
    }

    #[test]
    fn drop_all_combinations_safely() {
        let cases = [
            Decision { failed: None, fill: None, left: 0, reason: 0 },
            Decision { failed: Some(Reject::R0), fill: None, left: 1, reason: 2 },
            Decision { failed: Some(Reject::R26), fill: None, left: 1, reason: 2 },
            Decision { failed: Some(Reject::Message(String::new(), 0)), fill: None, left: 0, reason: 0 },
            Decision { failed: Some(Reject::Message(String::from("margin"), 7)), fill: None, left: 0, reason: 1 },
            Decision {
                failed: Some(Reject::Message(String::from("reject+fill"), 9)),
                fill: Some(Fill {
                    legs: [sample_leg(true, true), sample_leg(true, true)],
                    rest: [0; 7],
                }),
                left: 100,
                reason: 3,
            },
            Decision {
                failed: None,
                fill: Some(Fill {
                    legs: [sample_leg(false, true), sample_leg(true, false)],
                    rest: [0; 7],
                }),
                left: 0,
                reason: 0,
            },
        ];
        for decision in cases {
            drop_via_dyn(Box::new(decision));
        }
    }

    #[test]
    fn drop_zero_capacity_vecs_and_strings() {
        let empty_leg = || Leg {
            user: [0; 20],
            position: None,
            oid: 0,
            #[cfg(not(ctl_narrow_leg))]
            extra: None,
            #[cfg(ctl_narrow_leg)]
            extra: None,
            client: None,
            builder: Some(Builder { fee: 0, user: [0; 20], rows: Vec::new() }),
            detail: Some(Detail {
                kind: Kind::First,
                prefix: [0; 4],
                rows: UnsafeCell::new(Some(Vec::new())),
                rest: [0; 9],
            }),
            priority: None,
        };
        drop_via_dyn(Box::new(Decision {
            failed: Some(Reject::Message(String::new(), 0)),
            fill: Some(Fill { legs: [empty_leg(), empty_leg()], rest: [0; 7] }),
            left: 0,
            reason: 0,
        }));
    }
}
