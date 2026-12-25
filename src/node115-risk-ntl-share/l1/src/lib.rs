// SPDX-License-Identifier: MIT
//! Clean-room reconstruction of node #115 FDE `0x44dcf80..0x44dd1a4` (548 B), a leaf that
//! panics at `l1/src/clearinghouse/oracle/oracle.rs:433:18` (row index) and
//! `l1/src/clearinghouse/clearinghouse.rs:179:98` (`Option::unwrap`), and reports
//! saturated subtractions at `l1/src/qtys/impl_ntl.rs:70:1` through GOT slot `0x64e4ea8`.
//!
//! Observed in the target: argument registers (out-pointer, context pointer-to-pointer,
//! `u64` asset, item pointer), the context field offsets (+0 rows, +8 total, +0x18 scale,
//! +0x20 accumulator; +0x10 unread), 96-byte rows indexed by `asset % 10000` with `px` at
//! +0x20, `sz` at item +0x10, the `Option` tag word and the four output words, every
//! branch and constant. Inferred, not observed: all names, the meaning of the fields, and
//! that the caller is a closure (modelled as a plain function with the same ABI).
#![forbid(unsafe_code)]

use std::hint::black_box;
use std::panic::Location;

/// Stand-in for the out-of-line quantity overflow sink (node #115 `0x4524e40`).
#[inline(never)]
pub fn quantity_alert(kind: u32, location: &'static Location<'static>) {
    black_box((kind, location));
}

/// Signed notional. `Sub` saturates and reports, as the `impl_ntl.rs:70` sites do.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ntl(pub i64);

impl std::ops::Sub for Ntl {
    type Output = Ntl;
    fn sub(self, rhs: Ntl) -> Ntl {
        match self.0.checked_sub(rhs.0) {
            Some(v) => Ntl(v),
            None => {
                quantity_alert(0, Location::caller());
                Ntl(self.0.saturating_sub(rhs.0))
            }
        }
    }
}

impl std::ops::SubAssign for Ntl {
    fn sub_assign(&mut self, rhs: Ntl) {
        *self = *self - rhs;
    }
}

/// 96-byte per-asset row; only `px` (+0x20) is read.
pub struct Row {
    pub w: [u64; 4],
    pub px: u64,
    pub z: [u64; 7],
}

/// Only `sz` (+0x10) is read.
pub struct Item {
    pub a: u64,
    pub b: u64,
    pub sz: i64,
}

pub struct Ctx<'a> {
    pub rows: &'a Vec<Row>,
    pub total: &'a u64,
    pub other: &'a u64,
    pub scale: &'a i64,
    pub acc: &'a mut Ntl,
}

/// `ntl = px * sz`; `None` when `total == 0`; otherwise
/// `v = scale * (|ntl| / total)` as a clamped quantity, `acc -= v`,
/// and `Some((asset, sz, v - ntl, ntl))`.
#[inline(never)]
pub fn share(ctx: &mut &mut Ctx, asset: u64, item: &Item) -> Option<(u64, i64, Ntl, Ntl)> {
    let px = ctx.rows[(asset % 10000) as usize].px;
    let ntl = Ntl(i64::try_from(px).ok().and_then(|p| p.checked_mul(item.sz)).unwrap());
    let total = *ctx.total;
    if total == 0 {
        return None;
    }
    let x = {
        let r = ntl.0.unsigned_abs() as f64 / total as f64;
        *ctx.scale as f64 * r
    };
    let v = Ntl(ntl_share_qtys::ntl_i64_from_f64(x));
    let delta = v - ntl;
    *ctx.acc -= v;
    Some((asset, item.sz, delta, ntl))
}

/// Harness caller; not a target function.
#[inline(never)]
pub fn anchor() {
    let rows: Vec<Row> = black_box(Vec::new());
    let mut acc = Ntl(0);
    let mut c = Ctx { rows: &rows, total: &1, other: &2, scale: &3, acc: &mut acc };
    let mut r = &mut c;
    let it = Item { a: 0, b: 0, sz: black_box(4) };
    black_box(share(black_box(&mut r), black_box(5), &it));
}

/// One 0x48-byte entry in the two contiguous ranges of the #115 iterator
/// variant tested against 2 at 0x3db84b0. Only the low 32 bits of a and all of sz
/// are inspected in the value. The trailing bytes have no inferred type.
#[repr(C)]
pub struct ShareEntry {
    pub asset: u64,
    pub item: Item,
    pub tail: [u8; 40],
}

/// Collect over the current range and then the pending range (0x3db8470).
/// The target calls share for the first result and inlines it thereafter.
/// Both paths filter before looking up an oracle row.
pub fn collect_ranges(
    mut ctx: &mut Ctx<'_>,
    current: &[ShareEntry],
    pending: &[ShareEntry],
) -> Vec<(u64, i64, Ntl, Ntl)> {
    current
        .iter()
        .chain(pending)
        .filter(|e| e.item.sz != 0 && e.item.a as u32 == 0)
        .filter_map(|e| share(&mut ctx, e.asset, &e.item))
        .collect()
}
