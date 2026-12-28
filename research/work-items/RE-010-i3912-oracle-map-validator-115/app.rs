// SPDX-License-Identifier: MIT
//! Static comparison of the iii and ppp conversion, #115 0x46c73f0.
//! release, drop_out and destroy keep the shared destructors out of line.

use base::L1Map;
use err::*;
use std::hint::black_box as bb;
use std::num::NonZeroU64 as Px;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Inputs = L1Map<String, Option<String>>;
type Outputs = L1Map<usize, Option<Px>>;

fn checked(s: String) -> Result<String, L1Err> {
    if s.len() <= 100 {
        Ok(s)
    } else {
        Err(L1Err::TooLong)
    }
}
#[inline(never)]
fn release(a: Inputs) {
    let mut it = a.into_iter();
    bb(it.next());
}
#[inline(never)]
fn drop_out(a: Outputs) {
    for row in a {
        bb(row);
    }
}
#[inline(never)]
fn destroy(a: L1Err) {
    drop(a)
}

fn validate<K, V>(input: L1Map<K, V>) -> Result<L1Map<K, V>, L1Err> {
    let _keep = String::new();
    if input.len() <= 10000 {
        Ok(input)
    } else {
        Err(L1Err::TooLong)
    }
}
use px::from_decimal;

#[no_mangle]
#[inline(never)]
pub fn validate_prices(input: Inputs, dex: &Meta) -> Result<Outputs, L1Err> {
    let mut out = Outputs::default();
    for (k, v) in validate(input)? {
        let asset = lookup(&checked(k)?, dex)?;
        let val = v
            .map(|s| from_decimal(decimal(price_text(&s)?)?, dex.precision(asset)))
            .transpose()?;
        out.insert(asset, val);
    }
    Ok(out)
}
fn main() {
    bb(inspect_owned_text as *const ());
    bb(release as *const ());
    bb(drop_out as *const ());
    bb(destroy as *const ());
    bb(validate_prices as *const ());
}

/// Keep a second unwind site in the same unit to avoid trailing DW_CFA_nop padding.
#[inline(never)]
pub fn inspect_owned_text(text: String, inspect: fn(&str)) {
    inspect(&text);
}

#[cfg(test)]
mod tests;
