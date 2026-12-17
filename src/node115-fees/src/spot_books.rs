//! Book inputs to the spot balance reader at #115 0x3c11570.
use crate::{
    spot_index::{IndexError, SpotIndex},
    spot_routes::SpotRoutes,
    vlm::SpotQuote,
};

/// Resolved first signed keys at +168/+200 (zero for absent), and
/// stored word at +264 in a 288-byte record.
#[derive(Clone, Copy, Default)]
pub struct Book {
    pub keys: [i64; 2],
    pub stored: u64,
}

fn median(values: &mut [u64]) -> u64 {
    values.sort_unstable();
    values[(values.len() - 1) / 2].midpoint(values[values.len() / 2])
}

impl Book {
    fn local(self) -> u64 {
        let mut samples = [self.stored, 0, 0];
        let mut n = 1;
        for key in self.keys {
            if key != 0 {
                samples[n] = key.unsigned_abs();
                n += 1;
            }
        }
        match median(&mut samples[..n]) {
            0 => self.stored,
            v => v,
        }
    }

    // 0x3c06980. A missing side stays absent. Stored zero converts
    // to the full unit. A present value at the unit is rejected.
    fn opposite(self) -> Option<([u64; 2], u64)> {
        fn convert(x: u64) -> Option<u64> {
            100_000_000u64.checked_sub(x).filter(|&v| v != 0)
        }
        let side = |k: i64| {
            if k == 0 {
                Some(0)
            } else {
                convert(k.unsigned_abs())
            }
        };
        Some((
            [side(self.keys[1])?, side(self.keys[0])?],
            convert(self.stored)?,
        ))
    }
}

/// For coherent two-member mappings, combine both books in query units.
/// The order of the two stored prices affects acceptance at 0x3c1178b.
fn combined(local: Book, peer: Book, local_first: bool) -> Option<u64> {
    let ([bid, ask], stored) = peer.opposite()?;
    if local_first && local.stored == 0 {
        return None;
    }
    let [a, b] = local.keys.map(i64::unsigned_abs);
    let best_ask = match (b, ask) {
        (0, x) | (x, 0) => x,
        _ => b.min(ask),
    };
    let mut samples = [local.stored, stored, 0, 0, 0, 0];
    let mut n = 2;
    for price in [a.max(bid), best_ask] {
        if price != 0 {
            samples[n..n + 2].fill(price);
            n += 2;
        }
    }
    Some(median(&mut samples[..n])).filter(|&price| price != 0)
}

impl SpotRoutes<'_> {
    /// Resolve exclusion and the pair maps upstream. None means excluded
    /// or unmapped. A supplied token pair must have consistent reverse
    /// mappings. As in the reader, only singleton spot lists qualify.
    pub fn book_price(
        &self,
        pair: u64,
        books: &[Book],
        members: impl FnOnce(u64) -> Option<[u64; 2]>,
    ) -> u64 {
        self.try_book_price(pair, members, |id| {
            Ok::<_, std::convert::Infallible>(books[id as usize])
        })
        .unwrap()
    }

    pub(crate) fn try_book_price<E>(
        &self,
        pair: u64,
        members: impl FnOnce(u64) -> Option<[u64; 2]>,
        load: impl Fn(u64) -> Result<Book, E>,
    ) -> Result<u64, E> {
        let token = u64::from_le_bytes(self.pairs[pair as usize][..8].try_into().unwrap());
        let local = load(pair)?;
        let paired = members(token).and_then(|[a, b]| {
            let ([x], [y]) = (self.lists[a as usize], self.lists[b as usize]) else {
                return None;
            };
            let (peer, first) = if *x == pair && *y != pair {
                (*y, true)
            } else if *y == pair && *x != pair {
                (*x, false)
            } else {
                return None;
            };
            Some((peer, first))
        });
        let price = match paired {
            Some((peer, first)) => combined(local, load(peer)?, first),
            None => None,
        };
        Ok(price.unwrap_or_else(|| local.local()))
    }

    /// Price every selected leg from the same book vector before conversion.
    pub fn book_value(
        &self,
        indices: &[SpotIndex<'_>; 3],
        books: &[Book],
        members: impl Fn(u64) -> Option<[u64; 2]>,
        asset: u64,
        amount: u64,
    ) -> Result<SpotQuote, IndexError> {
        self.indexed_value(indices, asset, amount, |p| {
            self.book_price(p, books, &members)
        })
    }
}
