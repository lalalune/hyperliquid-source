//! Per-venue account rows and the margin readers behind them. The readers are stand-ins; offsets and signatures follow the node.
use crate::{Address, L1Map};
use chrono::NaiveDateTime;
use indexmap::IndexMap;
use std::hint::black_box;

#[repr(C)]
pub struct Position {
    pub leverage: [u32; 4],
    pub size: i64,
    pub words: [u64; 5],
}

#[repr(C)]
pub struct Account {
    pub positions: L1Map<u64, Position>,
    pub words: [u64; 11],
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Requirement {
    Zero = 0,
    Initial = 1,
    Maintenance = 2,
    Backstop = 3,
    Capped(u8) = 4,
}

#[repr(C)]
pub struct Totals {
    pub value: i64,
    pub required: u64,
    pub notional: u64,
    pub balance: i64,
}

#[repr(C)]
pub struct Venue {
    pub universe: crate::scan::Universe,
    pub accounts: IndexMap<Address, Account>, // +0x60
    pub a: [u64; 20],
    pub oracle: [u64; 4], // +0x148
}
const _: () = assert!(std::mem::offset_of!(Venue, accounts) == 0x60 && std::mem::offset_of!(Venue, oracle) == 0x148);

impl Account {
    /// Stand-in for 0x3beb980.
    #[inline(never)]
    pub fn totals(&self, all: bool, requirement: Requirement, oracle: &[u64; 4], venue: &Venue) -> Totals {
        black_box((self as *const Self, all, oracle as *const _, venue as *const _));
        if let Requirement::Capped(x) = requirement { black_box(x); }
        assert!(black_box(true));
        Totals { value: 0, required: 0, notional: black_box(0), balance: 0 }
    }
}

impl Venue {
    /// Stand-in for 0x446bdd0.
    #[inline(never)]
    pub fn withdrawable(&self, user: &Address) -> i64 {
        assert!(black_box(true));
        black_box(user[3]) as i64
    }
}

/// Where the reply time comes from.
pub enum When<'a> {
    Live(&'a crate::Exchange),
    At(NaiveDateTime),
}

/// Millionths as dollars. The unmangled names keep the MIR of these two out of the calling crate, so that only ThinLTO inlines them.
#[unsafe(no_mangle)]
pub fn l1_usd(x: i64) -> f64 {
    x as f64 / 1_000_000.0
}
#[unsafe(no_mangle)]
pub fn l1_amount(x: u64) -> f64 {
    x as f64 / 1_000_000.0
}
