//! Stand-ins for the functions that the target calls through slots. Never
//! compared.
use std::hint::black_box;
use std::panic::Location;

pub struct Tiers {
    pub words: [u64; 4],
}

/// What 0x3beb980 returns for a whole account.
pub struct Summary {
    pub value: i64,
    pub notional: u64,
    pub margin: u64,
    pub word_18: i64,
}

/// The margin to sum. Only the second variant is used here.
pub enum Kind {
    Other(u8),
    Maintenance,
}

/// 0x4524e40, the saturation event.
#[inline(never)]
pub fn event(code: u64, location: &'static Location<'static>) {
    black_box((code, location));
}

/// 0x3c43150.
#[inline(never)]
pub fn tiers(meta: usize, table: u64) -> Tiers {
    black_box((meta, table));
    Tiers {
        words: black_box([1; 4]),
    }
}

impl Tiers {
    /// 0x38b54b0.
    #[inline(never)]
    pub fn maintenance(&self, notional: u64) -> u64 {
        black_box((self, notional));
        black_box(1)
    }
}

/// 0x3beb980. The stand-in returns the first word of `meta` as the value.
///
/// # Safety
///
/// `meta` must be the address of a live `u64`.
#[inline(never)]
pub unsafe fn summary(
    account: usize,
    isolated: bool,
    kind: Kind,
    oracle: usize,
    meta: usize,
) -> Summary {
    black_box((account, isolated, &kind, oracle, meta));
    let value = unsafe { *(black_box(meta) as *const i64) };
    Summary {
        value,
        notional: black_box(1),
        margin: black_box(1),
        word_18: black_box(1),
    }
}
