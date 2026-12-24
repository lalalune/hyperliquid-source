//! MIT, RE-010 #3924. Node #115 validator_l1_stream inner handler: direct 0x2befe20, timed 0x54ccc20,
//! recording 0x54cc950 (712 B each). Layouts, limits, error tags and the call order are read from those
//! three bodies; names are chosen here. The callees outside this comparison are external contracts.
#![allow(dead_code, improper_ctypes)]
use std::collections::{BTreeSet, VecDeque};
use std::hint::black_box as b;

#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

pub type User = [u8; 20];
pub type Check = Result<(), Error>;

/// The node's shared error, 112 bytes; `Result<(), Error>` uses 0x1a2 for `Ok`.
/// Tags used here: E149 (0x95) not a validator, E175 (0xaf) not a float, E344 (0x158) too long.
pub mod err {
    include!("tags.rs");
}
pub use err::Error;

/// 16 bytes, align 4 (the parser's result keeps it at +4).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Decimal { flags: u32, hi: u32, lo: u32, mid: u32 }

#[derive(Clone, Copy)]
pub struct Date(i32);
#[derive(Clone, Copy)]
pub struct TimeOfDay { secs: u32, frac: u32 }
/// The block time, 12 bytes, align 4 (the shape of a date plus a time of day).
#[derive(Clone, Copy)]
pub struct Time { date: Date, time: TimeOfDay }

pub mod set {
    use std::collections::{BTreeSet, VecDeque};
    /// Sorted rows while small, a tree once large; the tree variant is the capacity niche.
    pub enum SmallSet<K> {
        Flat(VecDeque<K>),
        Tree(BTreeSet<K>),
    }

    impl<K: Ord> SmallSet<K> {
        pub fn contains(&self, k: &K) -> bool {
            match self {
                Self::Flat(rows) => rows.binary_search(k).is_ok(),
                Self::Tree(t) => t.contains(k),
            }
        }
    }

}
pub use set::SmallSet;

pub mod staking {
    use super::{SmallSet, User};
    /// The active validator addresses.
    pub struct Validators(pub SmallSet<User>);
    impl Validators {
        pub fn contains(&self, u: &User) -> bool {
            self.0.contains(u)
        }
    }
}
pub use staking::Validators;

/// `validatorL1Stream` payload.
pub struct StreamAction { pub risk_free_rate: String }

pub struct Tracker([u64; 8]);

macro_rules! copy {
    ($m:ident, $aux:expr, $vote:ident, $parse:ident, $float:ident) => {
        pub mod $m {
            use super::*;
            #[repr(C)]
            pub struct Exchange {
                head: [u64; 12],
                time: Time,
                a: [u8; 0xd98 - 0x6c],
                aux: [u8; $aux],
                validators: Validators,
                c: [u8; 0x37f0 - 0xd98 - 32],
                tracker: Tracker,
            }
            unsafe extern "Rust" {
                safe fn $parse(s: &str) -> Result<Decimal, Error>;
                safe fn $float(d: &Decimal) -> Option<f64>;
                safe fn $vote(t: &mut Tracker, time: &Time, user: &User, rate: f64) -> Check;
            }
            /// Build device: drop glue is a private copy per codegen unit, shared in the node by
            /// the other users of the error in the handler's unit. Taking its address here (as
            /// RE-001-i3925-vaults-error-drop does, with the I/O drop) keeps it one call.
            #[inline(never)]
            pub fn error_drop() -> unsafe fn(*mut Error) {
                std::ptr::drop_in_place
            }
            #[inline(never)]
            pub fn io_drop() -> unsafe fn(*mut std::io::Error) {
                std::ptr::drop_in_place
            }
            /// The rate as a double: decimal text, then the conversion (0xaf when it has none).
            fn parse_rate(s: &str) -> Result<f64, Error> {
                let d = $parse(s)?;
                $float(&d).ok_or(Error::E175)
            }
            /// Records one validator's rate.
            fn record_rate(t: &mut Tracker, time: &Time, user: &User, r: Result<f64, Error>) -> Check {
                let f = r?;
                $vote(t, time, user, f)
            }
            pub fn stream_inner(ex: &mut Exchange, user: &User, action: StreamAction) -> Check {
                if !ex.validators.contains(&user.clone()) {
                    return Err(Error::E149);
                }
                let rate = action.risk_free_rate;
                let time = ex.time;
                if rate.len() <= 100 {
                } else {
                    return Err(Error::E344(&rate));
                }
                let r = parse_rate(&rate);
                if let Ok(f) = r {
                    $vote(&mut ex.tracker, &time, user, f)
                } else {
                    return record_rate(&mut ex.tracker, &time, user, r);
                }
            }
        }
    };
}
copy!(direct, 0, vote_rate, parse_decimal, decimal_to_f64);
copy!(timed, 0, vote_rate, parse_decimal, decimal_to_f64);
copy!(recording, 0xb70, vote_rate, parse_decimal, decimal_to_f64);

extern crate ext;

fn main() {
    b((direct::error_drop(), direct::io_drop(), timed::error_drop(), timed::io_drop()));
    b((recording::error_drop(), recording::io_drop()));
    b((direct::stream_inner as *const (), timed::stream_inner as *const (), recording::stream_inner as *const ()));
}
