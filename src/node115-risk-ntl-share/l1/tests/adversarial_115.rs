// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use ntl_share_l1::{share, Ctx, Item, Ntl, Row};

fn mk_row(px: u64) -> Row {
    Row { w: [0; 4], px, z: [0; 7] }
}

#[test]
fn share_zero_total_returns_none_without_mutating_acc() {
    let rows = vec![mk_row(100), mk_row(250)];
    let mut acc = Ntl(999);
    let mut c = Ctx { rows: &rows, total: &0, other: &0, scale: &1000, acc: &mut acc };
    let mut r = &mut c;
    let item = Item { a: 0, b: 0, sz: 4 };
    assert!(share(&mut r, 1, &item).is_none());
    assert_eq!(c.acc.0, 999);
}

#[test]
fn share_computes_scaled_notional_and_wraps_asset_mod_10000() {
    let rows = vec![mk_row(50), mk_row(200)];
    let mut acc = Ntl(1_000);
    let mut c = Ctx { rows: &rows, total: &1_000, other: &0, scale: &500, acc: &mut acc };
    let mut r = &mut c;
    let item = Item { a: 0, b: 0, sz: -3 };
    // asset 10001 % 10000 == 1 -> px=200, ntl=-600, |ntl|/total=0.6, v=300, delta=900, acc=700
    let (a, sz, delta, ntl) = share(&mut r, 10_001, &item).expect("Some result");
    assert_eq!(a, 10_001);
    assert_eq!(sz, -3);
    assert_eq!(ntl.0, -600);
    assert_eq!(delta.0, 900);
    assert_eq!(c.acc.0, 700);
}

#[test]
fn ntl_sub_saturates_on_overflow_and_underflow() {
    assert_eq!((Ntl(i64::MIN) - Ntl(1)).0, i64::MIN);
    assert_eq!((Ntl(i64::MAX) - Ntl(-1)).0, i64::MAX);
}

#[test]
#[should_panic]
fn share_panics_on_out_of_bounds_asset_index() {
    let rows = vec![mk_row(10)];
    let mut acc = Ntl(0);
    let mut c = Ctx { rows: &rows, total: &1, other: &0, scale: &1, acc: &mut acc };
    let mut r = &mut c;
    let _ = share(&mut r, 5, &Item { a: 0, b: 0, sz: 1 });
}

#[test]
#[should_panic]
fn share_panics_on_px_sz_i64_overflow() {
    let rows = vec![mk_row(i64::MAX as u64)];
    let mut acc = Ntl(0);
    let mut c = Ctx { rows: &rows, total: &1, other: &0, scale: &1, acc: &mut acc };
    let mut r = &mut c;
    let _ = share(&mut r, 0, &Item { a: 0, b: 0, sz: 2 });
}
