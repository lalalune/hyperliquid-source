//! Scaling of fixed-point quantities by a factor. Field and function names are inferred.
#![allow(unused_must_use)]
use hl_num::finite_clamp;

#[global_allocator]
static ALLOC: hl_alloc::Jemalloc = hl_alloc::Jemalloc;

/// Product limited to the i64 range as f64, zero when not finite, then a saturating cast.
fn scale(x: i64, k: f64) -> i64 {
    finite_clamp(x as f64 * k, i64::MIN as f64, i64::MAX as f64) as i64
}

/// An unsigned quantity is stored as i64. Reading it back checks the sign.
macro_rules! unsigned_check {
    ($name:ident) => {
        #[inline]
        fn $name(x: i64) {
            u64::try_from(x).unwrap();
        }
    };
}

/*LINE847*/unsigned_check!(check_unsigned);

fn scale_unsigned(x: i64, k: f64) -> i64 {
    check_unsigned(x);
    scale(x, k).max(0)
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Totals {
    pub size: i64,
    pub keep0: u64,
    pub keep1: u64,
    pub signed0: i64,
    pub signed1: i64,
}

impl Totals {
    fn scaled(&self, k: f64) -> Totals {
        Totals {
            size: scale_unsigned(self.size, k),
            signed0: scale(self.signed0, k),
            keep0: self.keep0,
            keep1: self.keep1,
            signed1: scale(self.signed1, k),
        }
    }
}

#[repr(C)]
pub struct Record {
    pub head: [u64; 5],
    pub rows: Option<Vec<[u64; 4]>>,
    pub tail: [u64; 4],
    pub totals: Totals,
}

#[export_name = "scale_unsigned_qty"]
#[inline(never)]
pub fn scale_unsigned_qty(x: i64, k: f64) -> i64 {
    scale_unsigned(x, k)
}

#[export_name = "scale_record"]
#[inline(never)]
pub fn scale_record(record: Record, k: f64) -> Record {
    let totals = record.totals;
    let mut out = record;
    out.totals = totals.scaled(k);
    out
}

/// Quantity times (1 - fraction), with the same sign check. The result can be negative.
#[export_name = "scale_by_remainder"]
#[inline(never)]
pub fn scale_by_remainder(x: i64, fraction: f64) -> i64 {
    check_unsigned(x);
    scale(x, 1.0 - fraction)
}

#[repr(C)]
pub struct Rated {
    pub other: [u64; 0x9c],
    pub rate: f64,
}

const LIMIT: i64 = i64::MAX / 100;

fn limited(v: i64) -> i64 {
    if v.abs() > LIMIT {
        v.clamp(-LIMIT, LIMIT)
    } else {
        v
    }
}

/// Values above u64::MAX / 100 are returned unscaled.
#[export_name = "scale_u64_by_rate"]
#[inline(never)]
pub fn scale_u64_by_rate(r: &Rated, v: u64) -> u64 {
    if v > u64::MAX / 100 {
        return v;
    }
    let x = limited(finite_clamp(v as f64 * r.rate, i64::MIN as f64, i64::MAX as f64) as i64);
    if x > 0 {
        x as u64
    } else {
        0
    }
}

#[export_name = "scale_i64_by_rate"]
#[inline(never)]
pub fn scale_i64_by_rate(r: &Rated, v: i64) -> i64 {
    limited(scale(v, r.rate))
}
