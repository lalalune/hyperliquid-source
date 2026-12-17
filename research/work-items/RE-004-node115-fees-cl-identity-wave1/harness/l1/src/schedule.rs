//! Fee-schedule rate range checks (`0x36a1c20` validator, add range): the
//! rates of four slices are walked through a nested `Chain`; node #115 keeps
//! the inner three-slice `Chain::next` (`0x36e1b90`) out of line.
use std::hint::black_box;

pub struct RateTable {
    pub s1: Vec<f64>,
    pub s2: Vec<f64>,
    pub s3: Vec<f64>,
    pub s4: Vec<f64>,
    pub s5: Vec<f64>,
    pub s6: Vec<f64>,
}

#[inline]
fn add_rate_ok(x: f64) -> bool {
    x.abs() <= 0.001 && !(x > 0.0 && x < 0.0001)
}

#[inline(never)]
pub fn add_rates_ok_a(t: &RateTable) -> bool {
    for &x in t.s2.iter().chain(t.s5.iter()).chain(t.s4.iter()).chain(t.s6.iter()) {
        if !add_rate_ok(x) {
            return false;
        }
    }
    true
}

#[inline(never)]
pub fn add_rates_sum(t: &RateTable) -> f64 {
    let mut acc = 0.0;
    let mut it = t.s1.iter().chain(t.s2.iter()).chain(t.s3.iter()).chain(t.s4.iter());
    while let Some(&x) = it.next() {
        if x > 0.5 {
            break;
        }
        acc += x;
    }
    acc
}

#[inline(never)]
pub fn anchor() {
    black_box(add_rates_ok_a as fn(&RateTable) -> bool);
    black_box(add_rates_sum as fn(&RateTable) -> f64);
}
