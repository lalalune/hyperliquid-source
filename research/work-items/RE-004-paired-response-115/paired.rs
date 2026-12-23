#![forbid(unsafe_code)]
use indexmap::IndexMap;
use std::num::NonZeroU64;
#[repr(C)]
pub struct Meta {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<Token>,
    gap: [usize; 3],
    classes: Classes,
}
#[repr(C)]
struct Token {
    prefix: [u8; 80],
    pairs: Vec<usize>,
    suffix: [u8; 240],
}
#[repr(C)]
pub struct Classes {
    token: IndexMap<usize, usize>,
    skip: [u8; 0x90 - std::mem::size_of::<IndexMap<usize, usize>>()],
    outcomes: IndexMap<usize, Outcome>,
}
#[repr(C, align(16))]
pub struct Outcome {
    sides: [Side; 2],
    rest: [u8; 80],
}
#[repr(C)]
pub struct Book {
    prefix: [u8; 168],
    sides: [map::L1Map<std::num::NonZeroI64, [u64; 16]>; 2],
    tail: [u8; 56],
}
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod map;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
type Prices = [Option<NonZeroU64>; 2];
type PriceResult = Result<Prices, Error>;
fn merge(a: Prices, b: Prices) -> Prices {
    [
        match a[0] {
            Some(x) => match b[0] {
                Some(y) => Some(y.max(x)),
                None => a[0],
            },
            None => b[0],
        },
        match a[1] {
            Some(x) => match b[1] {
                Some(y) => Some(y.min(x)),
                None => a[1],
            },
            None => b[1],
        },
    ]
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Same,
    Unpaired = 3,
    Missing,
    Above = 8,
    Equal,
}
impl Classes {
    #[inline]
    fn lookup(&self, token: usize) -> Option<usize> {
        self.token.get(&token).copied()
    }
    #[inline]
    fn get(&self, key: usize) -> Option<&Outcome> {
        self.outcomes.get(&key)
    }
}
#[repr(C)]
struct Lookup<'a>(&'a Meta, &'a Vec<Book>, &'a Option<usize>, &'a Classes);
mod side {
    use super::*;
    impl Lookup<'_> {
        #[inline(never)]
        pub(super) fn side(&self, i: bool, row: &Side) -> PriceResult {
            let token = self
                .0
                .tokens
                .get(row.1.load(std::sync::atomic::Ordering::Relaxed))
                .unwrap();
            let [pair] = token.pairs[..] else {
                return Err(Error::Invalid);
            };
            let book = &self.1[pair];
            let top = |m: &map::L1Map<std::num::NonZeroI64, [u64; 16]>| {
                match m {
                    map::L1Map::Small(q) => q.front().map(|v| v.0),
                    map::L1Map::Large(t) => t.first_key_value().map(|v| *v.0),
                }
                .map(|k| k.unsigned_abs())
            };
            let [x, y] = [top(&book.sides[0]), top(&book.sides[1])];
            if self.2.map_or(i, |p| p != pair) {
                let invert = |p: Option<NonZeroU64>| {
                    p.map(|q| opposite(self.3, pair, q, self.0).map(|(_, v)| v))
                        .transpose()
                };
                let [a, b] = [invert(x), invert(y)];
                let x = a?;
                Ok([b?, x])
            } else {
                Ok([x, y])
            }
        }
    }
}

#[inline(never)]
/// The peer lookup is completed before checking the price.
pub fn opposite(
    c: &Classes,
    pair: usize,
    price: NonZeroU64,
    m: &Meta,
) -> Result<(usize, NonZeroU64), Error> {
    let other = peer(c, pair, m)?;
    let [spot] = m.tokens.get(other).unwrap().pairs[..] else {
        return Err(Error::Invalid);
    };
    let raw = 100_000_000u64
        .checked_sub(price.get())
        .ok_or(Error::Above)?;
    Ok((spot, NonZeroU64::new(raw).ok_or(Error::Equal)?))
}
/// Modeled on the linked return stores. Field order is checked below.
#[derive(Debug, PartialEq, Eq)]
pub enum Response {
    Ok { prices: Prices, key: usize },
    Err(Error),
}
#[inline(never)]
pub fn quote(m: &Meta, i: usize, books: &Vec<Book>) -> Response {
    let c = &m.classes;
    let Some(key) = c.lookup(m.spot(i)[0]) else {
        return Response::Err(Error::Unpaired);
    };
    let z = match paired(c, key, Some(i), m, books) {
        Ok(z) => z,
        Err(e) => return Response::Err(e),
    };
    Response::Ok { prices: z, key }
}
#[inline]
fn paired(
    c: &Classes,
    key: usize,
    pair: Option<usize>,
    m: &Meta,
    books: &Vec<Book>,
) -> PriceResult {
    let row = c.get(key).ok_or(Error::Missing)?;
    let ctx = Lookup(m, books, &pair, c);
    let mut sides = apply(&row.sides, |i, r| ctx.side(i, r));
    // Consume side zero first, leaving the second result in its array slot.
    let first = std::mem::replace(&mut sides[0], Ok([None, None]));
    Ok(merge(first?, sides[1]?))
}
// Keep map insertion and both query key widths instantiated across codegen units.
pub fn insert(m: &mut Meta, i: usize, x: Outcome) {
    let c = &mut m.classes;
    c.token.insert(i, i);
    c.outcomes.insert(i, x);
    std::hint::black_box(c.token.get(&i));
    std::hint::black_box(c.outcomes.get(&i));
}
pub fn lookup_u32(m: &mut IndexMap<u32, usize>, k: u32) {
    m.insert(k, 0);
    std::hint::black_box(m.get(&k));
}

#[inline]
fn apply<T, U>(row: &[T; 2], f: impl Fn(bool, &T) -> U) -> [U; 2] {
    [f(false, &row[0]), f(true, &row[1])]
}

// As in RE-006 bbo, keep the token read inside the side call. The target
// MOV cannot distinguish relaxed atomic storage from an ordinary word.
#[repr(C)]
struct Side([usize; 3], std::sync::atomic::AtomicUsize);

#[inline]
fn peer(c: &Classes, pair: usize, m: &Meta) -> Result<usize, Error> {
    let token = m.spot(pair)[0];
    let key = c.lookup(token).ok_or(Error::Unpaired)?;
    let sides = &c.get(key).ok_or(Error::Missing)?.sides;
    let other = sides
        .iter()
        .map(|x| x.1.load(std::sync::atomic::Ordering::Relaxed))
        .find(|&i| i != token)
        .ok_or(Error::Same)?;
    Ok(other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroI64;
    use std::sync::atomic::AtomicUsize;

    fn row(ids: [usize; 2]) -> Outcome {
        Outcome {
            sides: ids.map(|i| Side([0; 3], AtomicUsize::new(i))),
            rest: [0; 80],
        }
    }

    fn setup() -> Meta {
        Meta {
            pairs: vec![[0; 4], [1; 4]],
            tokens: (0..2)
                .map(|i| Token {
                    prefix: [0; 80],
                    pairs: vec![i],
                    suffix: [0; 240],
                })
                .collect(),
            gap: [0; 3],
            classes: Classes {
                token: IndexMap::from([(0, 7), (1, 7)]),
                skip: [0; 0x90 - std::mem::size_of::<IndexMap<usize, usize>>()],
                outcomes: IndexMap::from([(7, row([0, 1]))]),
            },
        }
    }

    fn book(levels: [i64; 2], tree: bool) -> Book {
        Book {
            prefix: [0; 168],
            tail: [0; 56],
            sides: levels.map(|n| {
                let entries = NonZeroI64::new(n).into_iter().map(|x| (x, [0; 16]));
                if tree {
                    map::L1Map::Large(entries.collect())
                } else {
                    map::L1Map::Small(entries.collect())
                }
            }),
        }
    }

    #[test]
    fn abi() {
        assert_eq!(size_of::<Token>(), 344);
        assert_eq!(size_of::<Book>(), 288);
        assert_eq!(std::mem::offset_of!(Book, sides), 168);
        assert_eq!(size_of::<Outcome>(), 144);
        assert_eq!(size_of::<Side>(), 32);
        assert_eq!(size_of::<Response>(), 32);
        let r = Response::Ok {
            key: 7,
            prices: [None, None],
        };
        let start = std::ptr::from_ref(&r).addr();
        let Response::Ok { key, prices } = &r else {
            unreachable!()
        };
        assert_eq!(std::ptr::from_ref(key).addr() - start, 8);
        assert_eq!(std::ptr::from_ref(prices).addr() - start, 16);
        assert_eq!(std::mem::offset_of!(Meta, classes), 72);
        assert_eq!(std::mem::offset_of!(Classes, outcomes), 144);
    }

    #[test]
    fn both_orientations() {
        let mut m = setup();
        let books = vec![
            book([-40, 60], false),
            book([-99_999_945, 99_999_950], true),
        ];
        for _ in 0..2 {
            assert_eq!(
                quote(&m, 0, &books),
                Response::Ok {
                    key: 7,
                    prices: [50, 55].map(NonZeroU64::new)
                }
            );
            assert_eq!(
                quote(&m, 1, &books),
                Response::Ok {
                    key: 7,
                    prices: [99_999_945, 99_999_950].map(NonZeroU64::new)
                }
            );
            m.classes.outcomes.insert(8, row([1, 0]));
        }
        let sparse = vec![book([0, 60], true), book([0, 99_999_950], false)];
        assert_eq!(
            quote(&m, 0, &sparse),
            Response::Ok {
                key: 7,
                prices: [50, 60].map(NonZeroU64::new)
            }
        );
        let empty = vec![book([0, 0], false), book([0, 0], true)];
        assert_eq!(
            quote(&m, 0, &empty),
            Response::Ok {
                key: 7,
                prices: [None, None]
            }
        );
    }

    #[test]
    fn failures() {
        let mut m = setup();
        let books = vec![
            book([-40, 60], false),
            book([-100_000_001, 100_000_000], false),
        ];
        assert_eq!(quote(&m, 0, &books), Response::Err(Error::Above));
        m.tokens[0].pairs.push(1);
        assert_eq!(quote(&m, 0, &books), Response::Err(Error::Invalid));
        m.classes.outcomes.clear();
        assert_eq!(quote(&m, 0, &books), Response::Err(Error::Missing));
        m.classes.token.shift_remove(&0);
        assert_eq!(quote(&m, 0, &books), Response::Err(Error::Unpaired));
        m.classes.token.clear();
        assert_eq!(quote(&m, 0, &books), Response::Err(Error::Unpaired));
    }

    #[test]
    fn unsigned_extremes_and_empty_levels() {
        let mut m = setup();
        m.classes.token.shift_remove(&1);
        let books = vec![book([i64::MIN, i64::MAX], true), book([0, 0], false)];
        for ids in [[0, 1], [1, 0]] {
            m.classes.outcomes.insert(7, row(ids));
            assert_eq!(
                quote(&m, 0, &books),
                Response::Ok {
                    key: 7,
                    prices: [1 << 63, i64::MAX as u64].map(NonZeroU64::new)
                }
            );
        }
    }

    #[test]
    #[should_panic]
    fn past_last_pair() {
        let m = setup();
        let _ = quote(&m, m.pairs.len(), &vec![]);
    }

    #[test]
    fn peer_bounds() {
        let mut m = setup();
        let convert = |m: &Meta, n| opposite(&m.classes, 0, NonZeroU64::new(n).unwrap(), m);
        assert_eq!(convert(&m, 99_999_999).unwrap(), (1, NonZeroU64::MIN));
        assert_eq!(convert(&m, 100_000_000), Err(Error::Equal));
        assert_eq!(convert(&m, u64::MAX), Err(Error::Above));
        m.classes.outcomes.insert(7, row([1, 0]));
        assert_eq!(convert(&m, 1).unwrap().0, 1);
        m.tokens[1].pairs.clear();
        assert_eq!(convert(&m, u64::MAX), Err(Error::Invalid));
        m.classes.outcomes.insert(7, row([0, 0]));
        assert_eq!(convert(&m, 1), Err(Error::Same));
    }

    #[test]
    #[should_panic]
    fn eager_second_read() {
        let mut m = setup();
        m.tokens[0].pairs.clear();
        m.classes.outcomes.insert(7, row([0, 2]));
        let _ = quote(&m, 0, &vec![]);
    }
}
