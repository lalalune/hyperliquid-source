//! Scratch: field-shape experiments for the 0x78-byte schedule image read by `0x3c18260`.
use crate::ledger::Address;
use indexmap::IndexMap;
use std::collections::hash_map::RandomState;
use std::hint::black_box;
use std::num::NonZeroU32;

const ALL_FF: Address = [0xff; 20];
const ALL_FE: Address = [0xfe; 20];

macro_rules! lab {
    ($m:ident, $rates:ty, $zero:expr, |$b:ident| $base:expr, { $($tf:ident : $tt:ty),* }) => {
        pub mod $m {
            use super::*;
            #[derive(Clone)]
            pub struct Tiers { $(pub $tf: $tt,)* pub kind: NonZeroU32 }
            #[derive(Clone)]
            pub struct Sched { pub rates: $rates, pub tiers: Option<Tiers>, pub scale: f64 }
            pub struct Row { pub schedule: Option<Sched>, pub rest: [u64; 12] }
            #[repr(C)]
            pub struct Tracker { pub pad0: [u8; 0x68], pub base: [u64; 4], pub pad1: [u8; 0x28], pub rows: IndexMap<Address, Row, RandomState> }

            #[inline(never)]
            pub fn schedule_for_t3c18260_b(t: &Tracker, user: &Address) -> Sched {
                if *user == ALL_FF || *user == ALL_FE {
                    return Sched { rates: $zero, tiers: None, scale: 0.0 };
                }
                if let Some(row) = t.rows.get(user) {
                    if let Some(s) = &row.schedule {
                        return s.clone();
                    }
                }
                let $b = &t.base;
                Sched { rates: $base, tiers: None, scale: 1.0 }
            }

            #[inline(never)]
            pub fn schedule_for_t3c18260_c(t: &Tracker, user: &Address) -> Sched {
                if *user == ALL_FF || *user == ALL_FE {
                    return Sched { rates: $zero, tiers: None, scale: 0.0 };
                }
                let $b = &t.base;
                t.rows.get(user).and_then(|row| row.schedule.clone()).unwrap_or(Sched { rates: $base, tiers: None, scale: 1.0 })
            }

            #[inline(never)]
            pub fn other(t: &Tracker, user: &Address) -> u64 {
                t.rows.get(user).map_or(0, |r| r.rest[0])
            }

            #[inline(never)]
            pub fn anchor() {
                black_box(schedule_for_t3c18260_b as fn(&Tracker, &Address) -> Sched);
                black_box(schedule_for_t3c18260_c as fn(&Tracker, &Address) -> Sched);
                black_box(other as fn(&Tracker, &Address) -> u64);
            }
        }
    };
}

#[derive(Clone)]
pub struct R5 { pub a: u64, pub b: u64, pub c: u64, pub d: u64, pub e: u64 }

lab!(au8f, [u64; 5], [0; 5], |b| [b[0], b[1], b[2], b[3], 0], { a: f64, b: f64, c: f64, d: f64, e: f64, f: f64, g: f64, h: f64 });
lab!(au8u, [u64; 5], [0; 5], |b| [b[0], b[1], b[2], b[3], 0], { a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64 });
lab!(auaf, [u64; 5], [0; 5], |b| [b[0], b[1], b[2], b[3], 0], { vals: [f64; 8] });
lab!(au4f, [u64; 5], [0; 5], |b| [b[0], b[1], b[2], b[3], 0], { a: [f64; 2], b: [f64; 2], c: [f64; 2], d: [f64; 2] });
lab!(r58f, R5, R5 { a: 0, b: 0, c: 0, d: 0, e: 0 }, |b| R5 { a: b[0], b: b[1], c: b[2], d: b[3], e: 0 }, { a: f64, b: f64, c: f64, d: f64, e: f64, f: f64, g: f64, h: f64 });
lab!(r58u, R5, R5 { a: 0, b: 0, c: 0, d: 0, e: 0 }, |b| R5 { a: b[0], b: b[1], c: b[2], d: b[3], e: 0 }, { a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64, h: u64 });
lab!(r5af, R5, R5 { a: 0, b: 0, c: 0, d: 0, e: 0 }, |b| R5 { a: b[0], b: b[1], c: b[2], d: b[3], e: 0 }, { vals: [f64; 8] });
lab!(r54u, R5, R5 { a: 0, b: 0, c: 0, d: 0, e: 0 }, |b| R5 { a: b[0], b: b[1], c: b[2], d: b[3], e: 0 }, { a: [u64; 2], b: [u64; 2], c: [u64; 2], d: [u64; 2] });

#[inline(never)]
pub fn anchor() {
    au8f::anchor();
    au8u::anchor();
    auaf::anchor();
    au4f::anchor();
    r58f::anchor();
    r58u::anchor();
    r5af::anchor();
    r54u::anchor();
}
