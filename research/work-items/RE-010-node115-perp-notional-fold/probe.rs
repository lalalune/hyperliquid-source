//! Perp order notional collection over a request slice, collected through
//! Result<Vec<(asset, notional)>, L1Err>. Built to compare the out-of-line
//! Map::try_fold step with node #115 0x294c250 / 0x543f7c0. The spot form of the
//! same closure is RE-010-i3919-exchange-spot-collect/collect.rs. Book lookup and
//! best-price reads are out-of-line stand-ins (only their call boundary is modelled).
#[allow(dead_code)]
#[path = "../RE-004-node115-wave20-fp-l1-census/harness/l1/src/err.rs"]
mod err;
use err::L1Err;
use std::hint::black_box;

#[repr(C)]
pub struct Request {
    kind: u32,
    pad: u32,
    size: u64,
    rest: [u64; 2],
    price: u64,
    asset: usize,
    tail: [u64; 3],
}

#[repr(C)]
pub struct Book(pub [u64; 36]);
#[repr(C)]
pub struct Clearinghouse(pub [u64; 8]);

#[repr(C)]
pub struct Ex {
    prefix: [u8; 0x7c0],
    chs: Vec<Clearinghouse>,
    rest: [u8; 0x100],
    perp_books: Vec<Book>,
}

type Rows = Vec<(usize, u64)>;
#[inline(never)]
fn collect<I: Iterator<Item = Result<(usize, u64), L1Err>>>(it: I) -> Result<Rows, L1Err> {
    it.collect()
}

#[inline(never)]
fn sides(inner: &[u64; 15]) -> [u64; 2] {
    black_box([inner[0], inner[1]])
}

#[inline(never)]
fn book(asset: usize, ex: &Ex) -> &Book {
    &ex.perp_books[asset % 10_000]
}

#[inline(always)]
fn perp_wire(a: usize) -> u32 {
    match u16::try_from(a) {
        Ok(small) if small <= 9_999 => return small.into(),
        _ => {}
    }
    if a > 99_899_999 {
        return u32::MAX;
    }
    core::hint::cold_path();
    a as u32 + 100_000
}

#[unsafe(no_mangle)]
pub fn perp(ex: &Ex, requests: &[Request]) -> Result<Rows, L1Err> {
    collect(requests.iter().map(|r| {
        if r.kind != 1 {
            return Err(L1Err::NotLimit);
        }
        let asset = r.asset;
        let size = r.size;
        let _ch = ex.chs.get(asset / 10_000).ok_or(L1Err::UnknownPdi).unwrap();
        let b = book(asset, ex);
        let [bid, ask] = sides(b.0[21..].try_into().unwrap());
        let Some(mid) = (if (bid == 0) | (ask == 0) | (bid.midpoint(ask) == 0) {
            None
        } else {
            Some(bid.midpoint(ask))
        }) else {
            return Err(L1Err::NoMarkPx(perp_wire(asset)));
        };
        let value = mid
            .max(r.price)
            .checked_mul(size)
            .and_then(|v| if v >= i64::MAX as u64 { None } else { Some(v) })
            .ok_or(L1Err::NotionalTooLarge)?;
        Ok((asset, value))
    }))
}
#[unsafe(no_mangle)]
pub fn perp2(ex: &Ex, requests: &[Request]) -> Result<Rows, L1Err> {
    perp(ex, requests)
}
