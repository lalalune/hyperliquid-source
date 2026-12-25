//! Notional value of every order of a perp request, collected through `Result<Vec<_>, L1Err>`.
#![allow(dead_code)]
use l1::dex_registry::clearinghouses::Clearinghouses;
use l1::err::L1Err;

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

/// `N` is the offset of the clearinghouse vector in the exchange state. It is 0x1330 here and 0x7c0 in the state type
/// that 0x294c250 and 0x543f7c0 read.
#[repr(C)]
pub struct Exchange<const N: usize> {
    prefix: [u8; N],
    clearinghouses: Clearinghouses,
    rest: [u64; 0x20],
    perp_books: Vec<Book>,
}

/// Stand-in for the perp book lookup: only its call boundary is modelled.
#[inline(never)]
fn book<const N: usize>(asset: usize, exchange: &Exchange<N>) -> &Book {
    &exchange.perp_books[asset % 10_000]
}

/// Stand-in for the best price of both sides: only its call boundary is modelled.
#[inline(never)]
fn sides(inner: &[u64; 15]) -> [u64; 2] {
    std::hint::black_box([inner[0], inner[1]])
}

#[inline(never)]
fn collect<I: Iterator<Item = Result<(usize, u64), L1Err>>>(orders: I) -> Result<Vec<(usize, u64)>, L1Err> {
    orders.collect()
}

/// The larger of the limit price and the mid price, times the size. No mid price is an error with the wire id of the asset.
fn perp_notionals<const N: usize>(exchange: &Exchange<N>, requests: &[Request]) -> Result<Vec<(usize, u64)>, L1Err> {
    collect(requests.iter().map(|r| {
        if r.kind != 1 {
            return Err(L1Err::NotLimit);
        }
        let asset = r.asset;
        let size = r.size;
        exchange.clearinghouses.get(asset);
        let [bid, ask] = sides(book(asset, exchange).0[21..].try_into().unwrap());
        let Some(mid) = (if (bid == 0) | (ask == 0) | (bid.midpoint(ask) == 0) { None } else { Some(bid.midpoint(ask)) }) else {
            return Err(L1Err::NoMarkPx(asset::wire(asset)));
        };
        let value = mid
            .max(r.price)
            .checked_mul(size)
            .and_then(|v| if v >= i64::MAX as u64 { None } else { Some(v) })
            .ok_or(L1Err::NotionalTooLarge)?;
        Ok((asset, value))
    }))
}

/// Exchange state with the clearinghouses at +0x1330.
pub fn notionals_1330(exchange: &Exchange<0x1330>, requests: &[Request]) -> Result<Vec<(usize, u64)>, L1Err> {
    perp_notionals(exchange, requests)
}
