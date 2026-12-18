// SPDX-License-Identifier: MIT
#![allow(dead_code, non_snake_case)]
use trading_state_encoders::{
    exch::{Boms, Date, FeeRateMap, UserTokenState},
    l1_map::L1Map,
    Token, User,
};
// FeeTrial and UserFeeState use the rate fields established by the
// optional-state reader. Keep the older encoder as a layout control.
struct FeeTrial {
    b: FeeRateMap,
    n: FeeRateMap,
    e: Date,
}
struct UserFeeState {
    r: FeeRateMap,
    b: Boms,
    t: Option<FeeTrial>,
    s: f64,
}
struct State<F> {
    r: Option<User>,
    F: F,
    m: L1Map<User, u64>,
    l: Option<Date>,
    T: L1Map<Token, UserTokenState>,
}
#[cfg(old_encoder)]
type FeeUserState = trading_state_encoders::book::FeeUserState;
#[cfg(not(old_encoder))]
type FeeUserState = State<Option<UserFeeState>>;
use rmp_serde::decode::Error;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Item = Result<(User, FeeUserState), Error>;
fn main() {
    use std::collections::btree_map::IntoIter;
    std::hint::black_box(<IntoIter<User,u64> as Iterator>::next as *const ());
    std::hint::black_box(<IntoIter<Token,UserTokenState> as Iterator>::next as *const ());
    std::hint::black_box(core::ptr::drop_in_place::<std::io::Error> as *const ());
    std::hint::black_box(core::ptr::drop_in_place::<Error> as *const ());
    std::hint::black_box(core::ptr::drop_in_place::<Item> as unsafe fn(*mut Item));
    std::hint::black_box(core::ptr::drop_in_place::<FeeUserState> as unsafe fn(*mut FeeUserState));
}

#[test]
fn row() {
    assert_eq!(size_of::<UserFeeState>(), 120);
    assert_eq!(size_of::<FeeUserState>(), 224);
    assert_eq!(size_of::<Item>(), 248);
    assert_eq!(
        size_of::<Result<(User, trading_state_encoders::book::FeeUserState), Error>>(),
        264
    );
}
#[test]
fn map_storage() {
    assert_eq!(std::mem::offset_of!(FeeUserState, F), 0);
    assert_eq!(std::mem::offset_of!(FeeUserState, m), 128);
    assert_eq!(std::mem::offset_of!(FeeUserState, T), 160);
    assert_eq!(size_of::<(User, u64)>(), 32);
    assert_eq!(size_of::<(Token, UserTokenState)>(), 56);
}
