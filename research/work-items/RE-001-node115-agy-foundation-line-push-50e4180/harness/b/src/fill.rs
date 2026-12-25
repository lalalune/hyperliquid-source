//! Stands for other code of the crate. It only decides how the compiler groups code into units.
use std::hint::black_box as bb;
#[inline(never)]
pub fn f1(a: u64) -> u64 {
    let mut x = a;
    if bb(x) > 100 { x = bb(x ^ 3); }
    if bb(x) > 101 { x = bb(x ^ 4); }
    if bb(x) > 102 { x = bb(x ^ 5); }
    if bb(x) > 103 { x = bb(x ^ 6); }
    if bb(x) > 104 { x = bb(x ^ 7); }
    if bb(x) > 105 { x = bb(x ^ 8); }
    if bb(x) > 106 { x = bb(x ^ 9); }
    if bb(x) > 107 { x = bb(x ^ 10); }
    if bb(x) > 108 { x = bb(x ^ 11); }
    if bb(x) > 109 { x = bb(x ^ 12); }
    if bb(x) > 110 { x = bb(x ^ 13); }
    if bb(x) > 111 { x = bb(x ^ 14); }
    x
}
#[inline(never)]
pub fn f2(a: u64) -> u64 {
    let mut x = a;
    if bb(x) > 200 { x = bb(x ^ 3); }
    if bb(x) > 201 { x = bb(x ^ 4); }
    if bb(x) > 202 { x = bb(x ^ 5); }
    if bb(x) > 203 { x = bb(x ^ 6); }
    if bb(x) > 204 { x = bb(x ^ 7); }
    if bb(x) > 205 { x = bb(x ^ 8); }
    if bb(x) > 206 { x = bb(x ^ 9); }
    if bb(x) > 207 { x = bb(x ^ 10); }
    if bb(x) > 208 { x = bb(x ^ 11); }
    if bb(x) > 209 { x = bb(x ^ 12); }
    if bb(x) > 210 { x = bb(x ^ 13); }
    if bb(x) > 211 { x = bb(x ^ 14); }
    x
}
#[inline(never)]
pub fn f3(a: u64) -> u64 {
    let mut x = a;
    if bb(x) > 300 { x = bb(x ^ 3); }
    if bb(x) > 301 { x = bb(x ^ 4); }
    if bb(x) > 302 { x = bb(x ^ 5); }
    if bb(x) > 303 { x = bb(x ^ 6); }
    if bb(x) > 304 { x = bb(x ^ 7); }
    if bb(x) > 305 { x = bb(x ^ 8); }
    if bb(x) > 306 { x = bb(x ^ 9); }
    if bb(x) > 307 { x = bb(x ^ 10); }
    if bb(x) > 308 { x = bb(x ^ 11); }
    if bb(x) > 309 { x = bb(x ^ 12); }
    if bb(x) > 310 { x = bb(x ^ 13); }
    if bb(x) > 311 { x = bb(x ^ 14); }
    x
}
#[inline(never)]
pub fn f4(a: u64) -> u64 {
    let mut x = a;
    if bb(x) > 400 { x = bb(x ^ 3); }
    if bb(x) > 401 { x = bb(x ^ 4); }
    if bb(x) > 402 { x = bb(x ^ 5); }
    if bb(x) > 403 { x = bb(x ^ 6); }
    if bb(x) > 404 { x = bb(x ^ 7); }
    if bb(x) > 405 { x = bb(x ^ 8); }
    if bb(x) > 406 { x = bb(x ^ 9); }
    if bb(x) > 407 { x = bb(x ^ 10); }
    if bb(x) > 408 { x = bb(x ^ 11); }
    if bb(x) > 409 { x = bb(x ^ 12); }
    if bb(x) > 410 { x = bb(x ^ 13); }
    if bb(x) > 411 { x = bb(x ^ 14); }
    x
}
#[inline(never)]
pub fn f5(a: u64) -> u64 {
    let mut x = a;
    if bb(x) > 500 { x = bb(x ^ 3); }
    if bb(x) > 501 { x = bb(x ^ 4); }
    if bb(x) > 502 { x = bb(x ^ 5); }
    if bb(x) > 503 { x = bb(x ^ 6); }
    if bb(x) > 504 { x = bb(x ^ 7); }
    if bb(x) > 505 { x = bb(x ^ 8); }
    if bb(x) > 506 { x = bb(x ^ 9); }
    if bb(x) > 507 { x = bb(x ^ 10); }
    if bb(x) > 508 { x = bb(x ^ 11); }
    if bb(x) > 509 { x = bb(x ^ 12); }
    if bb(x) > 510 { x = bb(x ^ 13); }
    if bb(x) > 511 { x = bb(x ^ 14); }
    x
}
#[inline(never)]
pub fn f6(a: u64) -> u64 {
    let mut x = a;
    if bb(x) > 600 { x = bb(x ^ 3); }
    if bb(x) > 601 { x = bb(x ^ 4); }
    if bb(x) > 602 { x = bb(x ^ 5); }
    if bb(x) > 603 { x = bb(x ^ 6); }
    if bb(x) > 604 { x = bb(x ^ 7); }
    if bb(x) > 605 { x = bb(x ^ 8); }
    if bb(x) > 606 { x = bb(x ^ 9); }
    if bb(x) > 607 { x = bb(x ^ 10); }
    if bb(x) > 608 { x = bb(x ^ 11); }
    if bb(x) > 609 { x = bb(x ^ 12); }
    if bb(x) > 610 { x = bb(x ^ 13); }
    if bb(x) > 611 { x = bb(x ^ 14); }
    x
}
#[inline(never)]
pub fn f7(a: u64) -> u64 {
    let mut x = a;
    if bb(x) > 700 { x = bb(x ^ 3); }
    if bb(x) > 701 { x = bb(x ^ 4); }
    if bb(x) > 702 { x = bb(x ^ 5); }
    if bb(x) > 703 { x = bb(x ^ 6); }
    if bb(x) > 704 { x = bb(x ^ 7); }
    if bb(x) > 705 { x = bb(x ^ 8); }
    if bb(x) > 706 { x = bb(x ^ 9); }
    if bb(x) > 707 { x = bb(x ^ 10); }
    if bb(x) > 708 { x = bb(x ^ 11); }
    if bb(x) > 709 { x = bb(x ^ 12); }
    if bb(x) > 710 { x = bb(x ^ 13); }
    if bb(x) > 711 { x = bb(x ^ 14); }
    x
}
#[inline(never)]
pub fn f8(a: u64) -> u64 {
    let mut x = a;
    if bb(x) > 800 { x = bb(x ^ 3); }
    if bb(x) > 801 { x = bb(x ^ 4); }
    if bb(x) > 802 { x = bb(x ^ 5); }
    if bb(x) > 803 { x = bb(x ^ 6); }
    if bb(x) > 804 { x = bb(x ^ 7); }
    if bb(x) > 805 { x = bb(x ^ 8); }
    if bb(x) > 806 { x = bb(x ^ 9); }
    if bb(x) > 807 { x = bb(x ^ 10); }
    if bb(x) > 808 { x = bb(x ^ 11); }
    if bb(x) > 809 { x = bb(x ^ 12); }
    if bb(x) > 810 { x = bb(x ^ 13); }
    if bb(x) > 811 { x = bb(x ^ 14); }
    x
}
pub fn keep() {
    bb(f1 as *const ());
    bb(f2 as *const ());
    bb(f3 as *const ());
    bb(f4 as *const ());
    bb(f5 as *const ());
    bb(f6 as *const ());
    bb(f7 as *const ());
    bb(f8 as *const ());
}
