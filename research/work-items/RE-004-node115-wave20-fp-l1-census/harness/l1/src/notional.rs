//! Order-notional collection over a request slice (`books.rs` spot path and
//! `dex_registry` perp path), collected through `Result<Vec<_>, L1Err>`.
use std::hint::black_box;

use crate::dex::{Asset, Book, SpotState};
use crate::err::L1Err;

/// Request row (0x48 B): kind at +0, size at +8, limit px at +0x20, asset at +0x28.
#[repr(C)]
pub struct Req {
    pub kind: u32,
    pub pad: u32,
    pub sz: u64,
    pub a: u64,
    pub b: u64,
    pub px: u64,
    pub asset: usize,
    pub rest: [u64; 3],
}

/// Exchange with spot books at +0x3ad8 (layout A) / +0x4648 (layout B).
#[repr(C)]
pub struct ExS1 {
    pub head: [u8; 0x90],
    pub spot: SpotState,
    pub pad: [u8; 0x3ad8 - 0xb0],
    pub spot_books: Vec<Book>,
}

#[repr(C)]
pub struct ExS2 {
    pub head: [u8; 0x90],
    pub spot: SpotState,
    pub pad: [u8; 0x4648 - 0xb0],
    pub spot_books: Vec<Book>,
}

/// Best bid/ask of a book side pair (0x22f6860; body not modelled).
#[inline(never)]
pub(crate) fn book_bbo(inner: &[u64; 0x120 / 8 - 21]) -> [u64; 2] {
    black_box(inner);
    black_box([1, 2])
}

/// Wire asset id for error reporting (0x46aae30; body not modelled).
#[inline(never)]
pub(crate) fn wire_asset_id(asset: Asset, spot: &SpotState) -> u32 {
    black_box((&asset, spot));
    black_box(7)
}

pub trait BookInner {
    fn inner(&self) -> &[u64; 0x120 / 8 - 21];
}
impl BookInner for Book {
    #[inline(always)]
    fn inner(&self) -> &[u64; 0x120 / 8 - 21] {
        self.0[21..].try_into().unwrap()
    }
}

#[inline(always)]
fn max_mid_first(px: u64, mid: u64) -> u64 {
    mid.max(px)
}

macro_rules! spot_notionals {
    ($t:ident, $name:ident, $pxmax:ident, |$b:ident, $a:ident| $mid:expr, |$v:ident| $chk:expr) => {
        #[inline(never)]
        pub fn $name(ex: &$t, reqs: &[Req]) -> Result<Vec<(usize, u64)>, L1Err> {
            reqs.iter()
                .map(|r| {
                    if r.kind != 1 {
                        return Err(L1Err::NotLimit);
                    }
                    let asset = r.asset;
                    let sz = r.sz;
                    let book = &ex.spot_books[asset];
                    let [$b, $a] = book_bbo(book.inner());
                    let Some(mid) = ($mid) else {
                        return Err(L1Err::NoMarkPx(wire_asset_id(Asset::Spot(asset), &ex.spot)));
                    };
                    let px = $pxmax(r.px, mid);
                    let ntl = px.checked_mul(sz).and_then(|$v| $chk).ok_or(L1Err::NotionalTooLarge)?;
                    Ok((asset, ntl))
                })
                .collect()
        }
    };
}
spot_notionals!(ExS1, spot_notionals_t294d730, max_mid_first,
    |bid, ask| if (bid == 0) | (ask == 0) | (bid.midpoint(ask) == 0) { None } else { Some(bid.midpoint(ask)) },
    |v| if v >= i64::MAX as u64 { None } else { Some(v) });
spot_notionals!(ExS1, spot_notionals_t5440250, max_mid_first,
    |bid, ask| if (bid == 0) | (ask == 0) | (bid.midpoint(ask) == 0) { None } else { Some(bid.midpoint(ask)) },
    |v| if v >= i64::MAX as u64 { None } else { Some(v) });
spot_notionals!(ExS2, spot_notionals_t543fb50, max_mid_first,
    |bid, ask| if (bid == 0) | (ask == 0) | (bid.midpoint(ask) == 0) { None } else { Some(bid.midpoint(ask)) },
    |v| if v >= i64::MAX as u64 { None } else { Some(v) });
// Modelling device: node #115 keeps these `Map::try_fold` instantiations out of line
// (their `from_iter` callers live in other codegen units). A second, identical
// instantiation gives the folded body more than one caller here, so LLVM likewise
// keeps it out of line instead of inlining it into `GenericShunt::next`.
spot_notionals!(ExS2, spot_notionals_t543fb50_dup, max_mid_first,
    |bid, ask| if (bid == 0) | (ask == 0) | (bid.midpoint(ask) == 0) { None } else { Some(bid.midpoint(ask)) },
    |v| if v >= i64::MAX as u64 { None } else { Some(v) });

#[inline(never)]
pub fn anchor() {
    black_box(book_bbo as fn(&[u64; 0x120 / 8 - 21]) -> [u64; 2]);
    black_box(wire_asset_id as fn(Asset, &SpotState) -> u32);
    black_box(spot_notionals_t294d730 as fn(&ExS1, &[Req]) -> Result<Vec<(usize, u64)>, L1Err>);
    black_box(spot_notionals_t5440250 as fn(&ExS1, &[Req]) -> Result<Vec<(usize, u64)>, L1Err>);
    black_box(spot_notionals_t543fb50_dup as fn(&ExS2, &[Req]) -> Result<Vec<(usize, u64)>, L1Err>);
    black_box(spot_notionals_t543fb50 as fn(&ExS2, &[Req]) -> Result<Vec<(usize, u64)>, L1Err>);
}
