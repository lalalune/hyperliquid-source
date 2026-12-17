//! Object probe for two #115 spot-order iterator layouts. Only try_process and
//! SpecFromIter are candidates. sides and wire are fixture adapters.
//! The object build uses the existing allocator shim. Tests use the host allocator.
#[cfg(not(test))]
extern crate base;
#[allow(dead_code)]
#[path = "../RE-004-node115-wave20-fp-l1-census/harness/l1/src/err.rs"]
mod err;
use err::L1Err;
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

type Rows = Vec<(usize, u64)>;
#[inline(never)]
fn collect<I: Iterator<Item = Result<(usize, u64), L1Err>>>(it: I) -> Result<Rows, L1Err> {
    it.collect()
}

#[repr(C)]
struct State<const N: usize> {
    prefix: [u8; 0x90],
    spot: [u64; 4],
    rest: [u8; N],
    books: Vec<[u64; 36]>,
}

#[allow(dead_code)]
enum Asset {
    Perp(usize),
    Spot(usize),
}

#[inline(never)]
fn sides(inner: &[u64; 15]) -> [u64; 2] {
    std::hint::black_box([inner[0], inner[1]])
}

#[inline(never)]
fn wire(a: Asset, spot: &[u64; 4]) -> u32 {
    std::hint::black_box(spot);
    match a {
        Asset::Spot(i) => i as u32,
        Asset::Perp(_) => 0,
    }
}

#[inline(always)]
fn spot<const N: usize>(context: &State<N>, requests: &[Request]) -> Result<Rows, L1Err> {
    collect(requests.iter().map(|r| {
        if r.kind != 1 {
            return Err(L1Err::NotLimit);
        }
        let asset = r.asset;
        let size = r.size;
        let [bid, ask] = sides(context.books[asset][21..].try_into().unwrap());
        let Some(mid) = (if (bid == 0) | (ask == 0) | (bid.midpoint(ask) == 0) {
            None
        } else {
            Some(bid.midpoint(ask))
        }) else {
            return Err(L1Err::NoMarkPx(wire(Asset::Spot(asset), &context.spot)));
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
fn first(s: &State<{ 0x3ad8 - 0xb0 }>, r: &[Request]) -> Result<Rows, L1Err> {
    spot(s, r)
}
#[unsafe(no_mangle)]
fn second(s: &State<{ 0x4648 - 0xb0 }>, r: &[Request]) -> Result<Rows, L1Err> {
    spot(s, r)
}
#[unsafe(no_mangle)]
fn preserve_abi() {
    std::hint::black_box(sides as fn(&[u64; 15]) -> [u64; 2]);
    std::hint::black_box(wire as fn(Asset, &[u64; 4]) -> u32);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state<const N: usize>() -> State<N> {
        let mut book = [0; 36];
        book[21..23].copy_from_slice(&[9, 12]);
        State {
            prefix: [0; 0x90],
            spot: [0; 4],
            rest: [0; N],
            books: vec![book],
        }
    }

    fn row(price: u64, size: u64) -> Request {
        Request {
            kind: 1,
            pad: 0,
            size,
            rest: [0; 2],
            price,
            asset: 0,
            tail: [0; 3],
        }
    }

    #[test]
    fn both_layouts_and_midpoint_floor() {
        assert_eq!(size_of::<Request>(), 72);
        assert_eq!(size_of::<L1Err>(), 112);
        assert_eq!(size_of::<Result<Rows, L1Err>>(), 112);
        assert_eq!(std::mem::offset_of!(State<0x3a28>, books), 0x3ad8);
        assert_eq!(std::mem::offset_of!(State<0x4598>, books), 0x4648);
        let rows = [row(4, 2), row(11, 3)];
        assert_eq!(first(&state(), &rows).unwrap(), [(0, 20), (0, 33)]);
        assert_eq!(second(&state(), &rows).unwrap(), [(0, 20), (0, 33)]);
        assert!(first(&state(), &[]).unwrap().is_empty());
    }

    #[test]
    fn stop_before_invalid_asset_and_enforce_strict_cap() {
        let cap = i64::MAX as u64;
        let mut invalid = row(0, 0);
        invalid.asset = 1;
        let mut bad = row(1, 1);
        bad.kind = 0;
        assert!(matches!(
            first(&state(), &[row(10, 1), bad, invalid]),
            Err(L1Err::NotLimit)
        ));
        assert_eq!(
            second(&state(), &[row(cap - 1, 1)]).unwrap(),
            [(0, cap - 1)]
        );
        for r in [row(cap, 1), row(u64::MAX, 2)] {
            assert!(matches!(
                second(&state(), &[r]),
                Err(L1Err::NotionalTooLarge)
            ));
        }
        let mut missing = state();
        missing.books[0][21] = 0;
        assert!(matches!(
            second(&missing, &[row(1, 1)]),
            Err(L1Err::NoMarkPx(0))
        ));
    }
}
