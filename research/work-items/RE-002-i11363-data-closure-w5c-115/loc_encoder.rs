#![forbid(unsafe_code)]
use core::panic::Location;
#[track_caller]
fn c() -> &'static Location<'static> { Location::caller() }















































































#[inline(never)] pub fn loc_85() -> &'static Location<'static> {
                                           c()
}
















#[inline(never)] pub fn loc_104() -> (&'static Location<'static>, &'static Location<'static>) {
(           c(),     c())
}
