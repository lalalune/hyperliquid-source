#![forbid(unsafe_code)]
use core::panic::Location;
#[track_caller]
fn c() -> &'static Location<'static> { Location::caller() }





















#[inline(never)] pub fn loc_27() -> &'static Location<'static> {
                                           c()
}
