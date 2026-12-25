// SPDX-License-Identifier: MIT
//! Keeps the distribution alive in a binary. Compiled, never run.
use base::Address;
use fees::{FeeTracker, FillFee, UserFees};

fn main() {
    let distribute: fn(&mut FeeTracker, &Address, u64, &FillFee) = FeeTracker::distribute;
    let get: for<'a> fn(&'a FeeTracker, &Address) -> Option<&'a UserFees> = FeeTracker::row;
    let get_mut: for<'a> fn(&'a mut FeeTracker, &Address) -> Option<&'a mut UserFees> =
        FeeTracker::row_mut;
    let forget: fn(&mut FeeTracker, &Address) -> bool = FeeTracker::forget;
    std::hint::black_box((distribute, get, get_mut, forget));
}
