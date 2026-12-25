// SPDX-License-Identifier: MIT
// Data-only build probe. No node entry point.
use book::{Leverage, Position};
use margin::{oracle::Row, state::UserState};
use std::mem::{offset_of, size_of};

#[no_mangle]
pub static BOOK_LAYOUT: [usize; 10] = [
    offset_of!(UserState, positions),
    offset_of!(UserState, balance),
    size_of::<(u64, Position)>(),
    offset_of!((u64, Position), 1),
    offset_of!(Position, leverage) + offset_of!(Leverage, mode),
    offset_of!(Position, leverage) + offset_of!(Leverage, by),
    offset_of!(Position, leverage) + offset_of!(Leverage, raw_usd),
    offset_of!(Position, size),
    size_of::<Row>(),
    offset_of!(Row, mark),
];
