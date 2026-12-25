// SPDX-License-Identifier: MIT
extern crate ntl_share_qtys;
use std::hint::black_box;
#[inline(never)]
fn convert(inputs: &[(i64, i64, &u64, &i64)], acc: &mut i64, rows: &mut Vec<(i64, i64)>) {
    for &(size, item, total, scale) in inputs {
        if !eligible(size) {
            continue;
        }
        if *total == 0 {
            continue;
        }
        let ratio = item.unsigned_abs() as f64 / *total as f64;
        let v = ntl_share_qtys::ntl_i64_from_f64(*scale as f64 * ratio);
        let delta = item_sub(v, item);
        *acc = item_sub(*acc, v);
        rows.push((delta, item));
    }
}
fn item_sub(a: i64, b: i64) -> i64 {
    a.checked_sub(b).unwrap_or_else(|| {
        alert();
        a.saturating_sub(b)
    })
}
#[inline(never)]
fn alert() {
    black_box(());
}
#[inline(never)]
fn eligible(size: i64) -> bool {
    size != 0
}
fn main() {
    convert(
        black_box(&[]),
        black_box(&mut 0),
        black_box(&mut Vec::new()),
    )
}
