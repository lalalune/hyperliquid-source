#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Address = [u8; 20];
#[repr(C)]
pub struct Pair {
    base: usize,
    quote: usize,
    rest: [u64; 2],
}
#[repr(C)]
pub struct Token {
    pad: [u64; 6],
    name: String,
    tail: [u64; 34],
}
#[repr(C)]
pub struct Meta {
    pairs: Vec<Pair>,
    tokens: Vec<Token>,
}
#[repr(C)]
pub struct State {
    pad: [u64; 2],
    meta: Meta,
}
#[repr(C)]
pub struct Request {
    bid: u64,
    ask: u64,
    pair: usize,
    size: u64,
    limit: u64,
    user: Address,
    sell: bool,
    allow: bool,
}
// Only the success niche and Minimum payload are known.
pub enum Error {
    Minimum(String, f64),
    E0,
    E1,
    E2,
    E3,
    E4,
    E5,
    E6,
    E7,
    E8,
    E9,
    E10,
    E11,
    E12,
    E13,
    E14,
    E15,
    E16,
    E17,
    E18,
    E19,
    E20,
    E21,
    E22,
    E23,
    E24,
    E25,
    E26,
}
#[cfg(not(test))]
extern "Rust" {
    fn closing(state: &State, user: Address, pair: usize, size: u64, sell: bool) -> bool;
    fn minimum(meta: &Meta, pair: usize) -> u64;
}
fn product(p: u64, s: u64) -> Option<u64> {
    p.checked_mul(s).filter(|x| *x < i64::MAX as u64)
}
/// # Safety
/// Requires Rust ABI definitions of closing and minimum compatible with the views below.
#[no_mangle]
pub unsafe fn check(state: &State, r: Request) -> Result<(), Error> {
    let Request {
        user,
        pair,
        sell,
        size,
        limit,
        bid,
        ask,
        allow,
    } = r;
    if allow && closing(state, user, pair, size, sell) {
        return Ok(());
    }
    let min = minimum(&state.meta, pair);

    if product(limit, size).is_some() {
        let other = [ask, bid][sell as usize];
        let price = (other != 0).then_some(other).map_or(limit, |other| {
            let keep_limit = if sell { limit > bid } else { limit < ask };
            if keep_limit {
                limit
            } else {
                other
            }
        });
        if product(price, size).is_some_and(|v| v >= min || user == [255; 20] || user == [238; 20])
        {
            return Ok(());
        }
    }
    let token = state.meta.pairs[pair].quote;
    Err(Error::Minimum(
        state
            .meta
            .tokens
            .get(token)
            .unwrap()
            .name
            .as_str()
            .to_owned(),
        min as i64 as f64 / 100_000_000.0,
    ))
}

// Synthetic inputs for the two unresolved calls.
#[cfg(test)]
fn minimum(_: &Meta, pair: usize) -> u64 {
    assert_eq!(pair, 0);
    1_000_000_000
}
#[cfg(test)]
fn closing(_: &State, user: Address, pair: usize, size: u64, sell: bool) -> bool {
    assert_eq!((user, pair, size), ([3; 20], 0, 1));
    sell
}
#[cfg(test)]
mod tests {
    use super::*;
    const MIN: u64 = 1_000_000_000;
    fn state(name: &str) -> State {
        State {
            pad: [0; 2],
            meta: Meta {
                pairs: vec![Pair {
                    base: 1,
                    quote: 0,
                    rest: [0; 2],
                }],
                tokens: vec![Token {
                    pad: [0; 6],
                    name: name.to_owned(),
                    tail: [0; 34],
                }],
            },
        }
    }
    fn order(limit: u64) -> Request {
        Request {
            limit,
            size: 1,
            pair: 0,
            bid: 0,
            ask: 0,
            allow: false,
            sell: false,
            user: [3; 20],
        }
    }
    fn run(s: &State, r: Request) -> Result<(), Error> {
        // SAFETY: tests use the two safe Rust definitions above.
        unsafe { check(s, r) }
    }
    #[test]
    fn layout_and_success() {
        assert_eq!(std::mem::size_of::<Pair>(), 32);
        assert_eq!(std::mem::size_of::<Token>(), 344);
        assert_eq!(std::mem::offset_of!(Request, allow), 61);
        let result = run(&state("Q"), order(MIN));
        assert!(result.is_ok());
        // SAFETY: on this pinned ABI the first word holds the initialized Ok niche.
        assert_eq!(
            unsafe { std::ptr::addr_of!(result).cast::<u64>().read() },
            0x8000_0000_0000_001b
        );
    }
    #[test]
    fn quote_name_and_scale() {
        for name in ["", "quote"] {
            let s = state(name);
            let Err(Error::Minimum(text, value)) = run(&s, order(MIN - 1)) else {
                panic!()
            };
            assert_eq!(text, name);
            assert_eq!(value, 10.);
            assert_eq!(text.capacity(), name.len());
            if !text.is_empty() {
                assert_ne!(text.as_ptr(), s.meta.tokens[0].name.as_ptr());
            }
        }
    }
    #[test]
    fn opposite_price() {
        let s = state("Q");
        assert!(run(
            &s,
            Request {
                bid: MIN,
                sell: true,
                ..order(1)
            }
        )
        .is_ok());
        assert!(run(
            &s,
            Request {
                ask: MIN - 1,
                ..order(MIN)
            }
        )
        .is_err());
        assert!(run(
            &s,
            Request {
                bid: 1,
                sell: true,
                ..order(MIN)
            }
        )
        .is_ok());
        assert!(run(
            &s,
            Request {
                ask: MIN,
                ..order(MIN - 1)
            }
        )
        .is_err());
    }
    #[test]
    fn both_products_before_exemption() {
        let s = state("Q");
        let cap = i64::MAX as u64 - 1;
        assert!(run(&s, order(cap)).is_ok());
        for byte in [255, 238] {
            let user = [byte; 20];
            assert!(run(&s, Request { user, ..order(0) }).is_ok());
            assert!(run(
                &s,
                Request {
                    user,
                    ask: 1,
                    ..order(cap + 1)
                }
            )
            .is_err());
            assert!(run(
                &s,
                Request {
                    user,
                    bid: cap + 1,
                    sell: true,
                    ..order(1)
                }
            )
            .is_err());
            assert!(run(
                &s,
                Request {
                    user,
                    size: 2,
                    ..order(1 << 63)
                }
            )
            .is_err());
            assert!(run(
                &s,
                Request {
                    user,
                    size: 2,
                    bid: 1 << 63,
                    sell: true,
                    ..order(1)
                }
            )
            .is_err());
            for i in 0..20 {
                let mut near = user;
                near[i] ^= 1;
                assert!(run(
                    &s,
                    Request {
                        user: near,
                        ..order(0)
                    }
                )
                .is_err());
            }
        }
    }
    #[test]
    fn early_exit() {
        let mut s = state("Q");
        s.meta.tokens.clear();
        assert!(run(
            &s,
            Request {
                allow: true,
                sell: true,
                ..order(u64::MAX)
            }
        )
        .is_ok());
        assert!(run(
            &s,
            Request {
                allow: true,
                ..order(MIN)
            }
        )
        .is_ok());
    }
    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn bad_pair() {
        let mut s = state("Q");
        s.meta.pairs.clear();
        let _ = run(&s, order(1));
    }
    #[test]
    #[should_panic(expected = "unwrap")]
    fn bad_quote() {
        let mut s = state("Q");
        s.meta.tokens.clear();
        let _ = run(&s, order(1));
    }
}
