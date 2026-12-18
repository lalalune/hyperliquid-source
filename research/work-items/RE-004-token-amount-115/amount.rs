#![forbid(unsafe_code)]
use indexmap::IndexMap;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Meta {
    prefix: [usize; 18],
    spot: Spot,
}
#[repr(C)]
pub struct Spot {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<Token>,
    gap: [usize; 3],
    classes: Classes,
}
#[repr(C)]
struct Token {
    prefix: [usize; 6],
    name: String,
    suffix: [usize; 34],
}
#[repr(C)]
pub struct Classes {
    by_token: IndexMap<usize, usize>,
    gap: [usize; 9],
    outcomes: IndexMap<usize, Outcome>,
}
#[repr(C, align(16))]
struct Outcome {
    sides: [[usize; 4]; 2],
    tail: [usize; 10],
}
#[repr(u8)]
pub enum Error {
    NotMember = 2,
    Missing = 4,
}

impl Classes {
    #[inline(never)]
    pub fn side_of(&self, token: usize) -> Result<Option<(usize, bool)>, Error> {
        let Some(key) = self.by_token.get(&token).copied() else {
            return Ok(None);
        };
        let outcome = self.outcomes.get(&key).ok_or(Error::Missing)?;
        let side = if outcome.sides[0][3] == token {
            false
        } else if outcome.sides[1][3] == token {
            true
        } else {
            return Err(Error::NotMember);
        };
        Ok(Some((key, side)))
    }
}
#[inline(never)]
pub fn token_name(key: usize, meta: &Spot) -> String {
    if let Some((id, side)) = meta.classes.side_of(key).unwrap_or_default() {
        let base = id.saturating_mul(10);
        let (sum, overflow) = base.overflowing_add(side as usize);
        let code = if overflow {
            base.saturating_add(side as usize)
        } else {
            sum
        };
        format!("+{code}")
    } else if key == 0 {
        "USDC".to_owned()
    } else {
        meta.tokens.get(key).unwrap().name.clone()
    }
}
// Compare monotone bit keys. Only +0 has the midpoint key.
fn zero(x: f64) -> bool {
    let sign = 1_u64 << 63;
    let bits = x.to_bits();
    let ordered = if x.is_sign_negative() {
        !bits
    } else {
        bits | sign
    };
    ordered == sign
}

#[inline(never)]
fn combine(
    m: &Meta,
    key: usize,
    preferred: f64,
    fallback: f64,
    name: String,
    extra: f64,
    other: String,
) -> (f64, String, f64) {
    let (name, value) = if preferred > 0.0 {
        (name, preferred)
    } else if zero(fallback) {
        (name, fallback)
    } else {
        (token_name(key, &m.spot), fallback)
    };
    if zero(extra) || other == "HYPE" {
        (value, name, extra)
    } else if name == other {
        (value + extra, name, 0.0)
    } else if zero(value) {
        drop(name);
        (extra, other, 0.0)
    } else {
        (value, name, 0.0)
    }
}

pub fn amounts(
    m: &Meta,
    key: usize,
    preferred: f64,
    fallback: f64,
    name: String,
    extra: f64,
    other: String,
) -> (f64, String, f64) {
    combine(m, key, preferred, fallback, name, extra, other)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Meta {
        let mut classes = Classes {
            by_token: IndexMap::new(),
            gap: [0; 9],
            outcomes: IndexMap::new(),
        };
        classes.by_token.extend([(2, 7), (3, 7), (4, 7), (5, 8)]);
        classes.outcomes.insert(
            7,
            Outcome {
                sides: [[0, 0, 0, 2], [0, 0, 0, 3]],
                tail: [0; 10],
            },
        );
        let tokens = ["unused", "ONE", "TWO", "THREE", "FOUR", "FIVE"]
            .into_iter()
            .map(|s| Token {
                prefix: [0; 6],
                name: s.into(),
                suffix: [0; 34],
            })
            .collect();
        Meta {
            prefix: [0; 18],
            spot: Spot {
                pairs: Vec::new(),
                tokens,
                gap: [0; 3],
                classes,
            },
        }
    }
    #[test]
    fn layout_and_names() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Meta, spot), 144);
        assert_eq!(offset_of!(Spot, classes), 72);
        assert_eq!(offset_of!(Classes, outcomes), 144);
        assert_eq!(size_of::<Outcome>(), 144);
        assert_eq!(size_of::<Token>(), 344);
        assert_eq!(offset_of!(Token, name), 48);
        let mut m = fixture();
        for (i, name) in ["USDC", "ONE", "+70", "+71", "FOUR", "FIVE"]
            .iter()
            .enumerate()
        {
            assert_eq!(token_name(i, &m.spot), *name);
        }
        let c = &mut m.spot.classes;
        c.by_token.insert(3, usize::MAX);
        let row = c.outcomes.shift_remove(&7).unwrap();
        c.outcomes.insert(usize::MAX, row);
        assert_eq!(token_name(3, &m.spot), "+18446744073709551615");
    }
    #[test]
    fn priority_and_extra() {
        let m = fixture();
        let f = |x, y, z, t: &str| amounts(&m, 1, x, y, "HYPE".into(), z, t.into());
        assert_eq!(f(1., 2., 3., "HYPE"), (1., "HYPE".into(), 3.));
        assert_eq!(f(-1., 2., 3., "ONE"), (5., "ONE".into(), 0.));
        assert_eq!(f(f64::NAN, 2., 3., "ONE"), (5., "ONE".into(), 0.));
        assert_eq!(f(0., 0., 3., "OTHER"), (3., "OTHER".into(), 0.));
        assert_eq!(f(0., 2., 3., "OTHER"), (2., "ONE".into(), 0.));
        assert_eq!(f(0., 2., -3., "HYPE"), (2., "ONE".into(), -3.));
        assert_eq!(f(0., 2., 3., "HYPE!"), (2., "ONE".into(), 0.));
        assert_eq!(f(0., 2., 3., "one"), (2., "ONE".into(), 0.));
    }
    #[test]
    fn signed_zero_and_unordered() {
        let m = fixture();
        let f = |y, z| amounts(&m, 1, 0., y, "BASE".into(), z, "ALT".into());
        assert_eq!(f(0., 0.), (0., "BASE".into(), 0.));
        let r = f(-0., 3.);
        assert_eq!(r.0.to_bits(), 1 << 63);
        assert_eq!(r.1, "ONE");
        assert_eq!(r.2, 0.);
        assert_eq!(f(0., -0.).0.to_bits(), 1 << 63);
        assert_eq!(f(0., -0.).1, "ALT");
        assert!(f(0., f64::NAN).0.is_nan());
        assert_eq!(f(0., f64::from_bits(1)).1, "ALT");
    }
    #[test]
    #[should_panic]
    fn bad_metadata() {
        amounts(&fixture(), 123, 0., 1., "A".into(), 1., "B".into());
    }
}
