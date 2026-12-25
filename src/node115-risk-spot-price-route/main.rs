//! RE-007, #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
//! Inferred layouts. Pair lists, quote indices and quote precision are used.
#[path = "../node115-risk-book-chain/src/main.rs"]
mod book;
#[cfg(not(test))]
use std::hint::black_box;

#[repr(C)]
struct Token {
    head: [u64; 9],
    size_decimals: u8,
    wei_decimals: u8,
    padding: [u8; 6],
    pairs: Vec<usize>,
    rest: [u64; 30],
}
#[repr(C)]
struct Meta {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<Token>,
}
#[repr(C)]
struct Spot {
    head: [u64; 2],
    meta: Meta,
    middle: [u64; 3],
    book: book::Book,
}

impl Meta {
    fn list(&self, k: usize) -> &[usize] {
        &self.tokens.get(k).unwrap().pairs
    }
    fn quote(&self, p: usize) -> usize {
        self.pairs[p][1]
    }
    fn direct(&self, indices: &[usize]) -> Option<usize> {
        indices.iter().copied().find(|&p| self.quote(p) == 0)
    }
}
// Match the observed three lookups with by-value intermediate keys.
impl book::Book {
    fn successor(&self, id: u64) -> Option<u64> {
        self.ids2.get(&id).copied()
    }
    fn record(&self, id: u64) -> Option<&book::Asset> {
        self.assets.get(&id)
    }
}

#[inline(always)]
fn suppressed(b: &book::Book, k: u64) -> bool {
    let Some(&first) = b.ids.get(&k) else {
        return false;
    };
    let Some(second) = b.successor(first) else {
        return false;
    };
    b.record(second).is_some_and(|row| row.rest[3] == first)
}

// Reuse the #115 arithmetic, preserving its overflow rounding and zero sentinel.
#[allow(dead_code)]
#[path = "../node115-assets/src/scaled_product.rs"]
mod kernel;

impl Token {
    fn scale(&self) -> Option<std::num::NonZeroU64> {
        let exponent = self.wei_decimals.checked_sub(self.size_decimals)?;
        std::num::NonZeroU64::new(10)?.checked_pow(exponent.into())
    }
}

// #115 0x3bf64ab -> 0x3c201e0. Scale by the original pair's quote token.
#[inline(never)]
fn combine(a: u64, b: u64, p: usize, meta: &Meta) -> u64 {
    let quote = meta.tokens.get(meta.quote(p)).unwrap();
    kernel::scaled_product(a, b, quote.scale().unwrap())
}

#[inline(never)]
fn route(s: &Spot, k: usize, ctx: &u64) -> u64 {
    if k == 0 || suppressed(&s.book, k as u64) {
        return 0;
    }
    let m = &s.meta;
    let pairs = m.list(k);
    if let Some(direct) = m.direct(pairs) {
        return ext::price(s as *const _ as *const u8, direct, ctx);
    }
    let Some(&first) = pairs.first() else {
        return 0;
    };
    let mid = m.quote(first);
    let Some(other) = m.direct(m.list(mid)) else {
        return 0;
    };
    let a = ext::price(s as *const _ as *const u8, other, ctx);
    let b = ext::price(s as *const _ as *const u8, first, ctx);
    combine(a, b, first, m)
}
#[cfg(not(test))]
fn main() {
    black_box(route as fn(&Spot, usize, &u64) -> u64);
    black_box(book::other_asset as fn(&mut book::Book, u64) -> u64);
    black_box(book::other_id as fn(&mut book::Book, u64) -> u64);
    black_box(book::raw_id as fn(&book::Book, u64, u64) -> u64);
    black_box(book::raw_asset as fn(&book::Book, u64, u64) -> u64);
}

#[cfg(test)]
mod ext {
    use std::cell::RefCell;
    thread_local! {pub static READS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };}
    thread_local! {
        pub static PRICES: std::cell::Cell<[u64; 3]> = const { std::cell::Cell::new([10, 11, 12]) };
    }
    pub fn price(_: *const u8, pair: usize, _: &u64) -> u64 {
        READS.with(|r| r.borrow_mut().push(pair));
        PRICES.with(|prices| prices.get()[pair])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn token(pairs: Vec<usize>) -> Token {
        Token {
            head: [0; 9],
            size_decimals: 0,
            wei_decimals: 0,
            padding: [0; 6],
            pairs,
            rest: [0; 30],
        }
    }
    fn spot() -> Spot {
        Spot {
            head: [0; 2],
            middle: [0; 3],
            meta: Meta {
                pairs: vec![[1, 2, 0, 0], [1, 0, 0, 0], [2, 0, 0, 0]],
                tokens: vec![token(vec![]), token(vec![0, 1]), token(vec![2])],
            },
            book: book::Book {
                ids: Default::default(),
                ids2: Default::default(),
                rows: Default::default(),
                assets: Default::default(),
            },
        }
    }
    fn check(s: &Spot, k: usize, result: u64, expected: &[usize]) {
        assert_eq!(route(s, k, &0), result);
        ext::READS.with(|r| assert_eq!(r.take(), expected));
    }
    #[test]
    fn fast_path_and_suppression() {
        let mut s = spot();
        assert_eq!(std::mem::offset_of!(Spot, book), 0x58);
        assert_eq!(std::mem::size_of::<Token>(), 0x158);
        check(&s, 0, 0, &[]);
        check(&s, 1, 11, &[1]);
        for n in [1, 2] {
            s.book.ids.insert(n, n + 10);
            s.book.ids2.insert(n + 10, n + 20);
            s.book.assets.insert(
                n + 20,
                book::Asset {
                    name: String::new(),
                    rest: [0; 10],
                },
            );
            check(&s, 1, 11, &[1]);
            s.book.assets.get_mut(&21).unwrap().rest[3] = 11;
            check(&s, 1, 0, &[]);
            s.book.assets.get_mut(&21).unwrap().rest[3] = 0;
        }
    }
    #[test]
    fn only_first_bridge_and_no_recursion() {
        let mut s = spot();
        s.meta.tokens[1].pairs = vec![0];
        check(&s, 1, 120, &[2, 0]);
        s.meta.tokens[2].pairs = vec![0];
        check(&s, 1, 0, &[]);
        s.meta.tokens[1].pairs.clear();
        check(&s, 1, 0, &[]);
    }
    fn bridge(size: u8, wei: u8) -> Spot {
        let mut s = spot();
        s.meta.tokens[1].pairs = vec![0];
        s.meta.tokens[2].size_decimals = size;
        s.meta.tokens[2].wei_decimals = wei;
        s
    }
    #[test]
    fn quote_scale_and_overflow_order() {
        assert_eq!(std::mem::offset_of!(Token, size_decimals), 0x48);
        assert_eq!(std::mem::offset_of!(Token, wei_decimals), 0x49);
        assert_eq!(std::mem::offset_of!(Token, pairs), 0x50);
        let s = bridge(5, 6);
        for (a, b, expected) in [
            (12, 13, 15),
            (0, 13, 0),
            (3, 3, 0),
            (9_223_372_036_854_775_809, 3, 2_767_011_611_056_432_740),
            (u64::MAX, 10, u64::MAX),
            (10, u64::MAX, u64::MAX),
            (u64::MAX, 11, 0),
        ] {
            ext::PRICES.with(|prices| prices.set([b, 11, a]));
            check(&s, 1, expected, &[2, 0]);
        }
        ext::PRICES.with(|prices| prices.set([u64::MAX, 11, 1]));
        check(&bridge(0, 19), 1, 1, &[2, 0]);
        ext::PRICES.with(|prices| prices.set([10, 11, 12]));
    }
    #[test]
    fn invalid_scale_only_panics_after_both_reads() {
        for mut s in [bridge(2, 1), bridge(0, 20)] {
            ext::PRICES.with(|prices| prices.set([0, 11, 0]));
            assert!(std::panic::catch_unwind(|| route(&s, 1, &0)).is_err());
            ext::READS.with(|r| assert_eq!(r.take(), [2, 0]));
            s.meta.tokens[1].pairs.push(1);
            check(&s, 1, 11, &[1]);
        }
        ext::PRICES.with(|prices| prices.set([10, 11, 12]));
    }
    #[test]
    #[should_panic]
    fn past_token_end() {
        route(&spot(), 3, &0);
    }
    #[test]
    #[should_panic]
    fn past_pair_end() {
        let mut s = spot();
        s.meta.tokens[1].pairs = vec![3];
        route(&s, 1, &0);
    }
}
