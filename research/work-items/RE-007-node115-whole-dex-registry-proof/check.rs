// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
// Only check is compared. Lookup and DEFAULT model the linkage and layout.
use deps::{Error, User};
static DEFAULT: std::sync::LazyLock<User> = std::sync::LazyLock::new(|| User([0; 15]));

#[repr(C)]
pub struct House {
    prefix: [u64; 12],
    users: [u64; 29],
    oracle: [u64; 3],
    gap: [u8; 0x378 - 0x160],
    enabled: Option<String>,
    pad: [u8; 0x488 - 0x390],
    base: u64,
    extended: u64,
    reserved: [u64; 2],
    current: i64,
    tail: [u8; 0x510 - 0x4b0],
}

#[inline(never)]
fn lookup<'a>(map: &'a [u64; 29], key: &[u8; 20]) -> Option<&'a User> {
    std::hint::black_box((map, key));
    std::hint::black_box(None)
}

fn order(f: f64) -> u64 {
    f.to_bits() ^ (1 << 63)
}
fn larger(a: f64, b: f64) -> f64 {
    if order(a) < order(b) {
        b
    } else {
        a
    }
}

#[inline(never)]
fn check(
    houses: &[House],
    from: (usize, usize),
    to: Option<usize>,
    key: &[u8; 20],
    amount: u64,
) -> Result<(), Error> {
    let Some(index) = to else { return Ok(()) };
    if from.0 != 0 && from.1 == index {
        return Ok(());
    }
    let h = houses.get(index).ok_or(Error::UnknownPdi).unwrap();
    if h.enabled.is_some() {
        let (base, extended) = (h.base, h.extended);
        let current = h.current.max(0) as u64;
        let total = current.wrapping_add(amount);
        let user = lookup(&h.users, key).unwrap_or(&DEFAULT);
        #[cfg(test)]
        let need = {
            let _ = user;
            h.prefix[0] as i64
        };
        #[cfg(not(test))]
        let need = deps::shortfall(user, &h.oracle, &h.prefix);
        if total > base {
            let left = if base > current {
                (base - current) as f64 / 1e6
            } else {
                0.0
            };
            if need == 0 {
                return Err(Error::Limit(left));
            }
            if total > extended || amount > need as u64 {
                let extra = if extended > current {
                    (extended - current) as f64 / 1e6
                } else {
                    0.0
                };
                let cap = need as f64 / 1e6;
                return Err(Error::Limit(larger(
                    left,
                    if order(extra) < order(cap) {
                        extra
                    } else {
                        cap
                    },
                )));
            }
        }
    }
    Ok(())
}

pub fn invoke(
    houses: &[House],
    from: Option<usize>,
    to: Option<usize>,
    key: &[u8; 20],
    amount: u64,
) -> Result<(), Error> {
    check(
        houses,
        (from.is_some() as usize, from.unwrap_or(0)),
        to,
        key,
        amount,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn house(need: u64) -> House {
        House {
            prefix: [need; 12],
            users: [0; 29],
            oracle: [0; 3],
            gap: [0; 0x218],
            enabled: Some(String::new()),
            pad: [0; 0xf8],
            base: 5_000_000,
            extended: 9_000_000,
            reserved: [0; 2],
            current: 3_000_000,
            tail: [0; 0x60],
        }
    }
    fn run(h: House, amount: u64) -> Option<f64> {
        match invoke(&[h], None, Some(0), &[0; 20], amount) {
            Ok(()) => None,
            Err(Error::Limit(limit)) => Some(limit),
            _ => panic!(),
        }
    }
    #[test]
    fn admission() {
        assert_eq!(size_of::<House>(), 0x510);
        assert!(invoke(&[], Some(3), Some(3), &[0; 20], 1).is_ok());
        assert!(invoke(&[], None, None, &[0; 20], 1).is_ok());
        assert_eq!(
            run(
                House {
                    enabled: None,
                    ..house(0)
                },
                12_000_000
            ),
            None
        );
        assert_eq!(run(house(0), 2_000_000), None);
        assert_eq!(run(house(0), 2_000_001), Some(2.0));
        assert_eq!(run(house(4_000_000), 4_000_000), None);
        assert_eq!(run(house(4_000_000), 4_000_001), Some(4.0));
        assert_eq!(run(house(7_000_000), 6_000_000), None);
        assert_eq!(run(house(7_000_000), 6_000_001), Some(6.0));
        assert_eq!(run(house(1), 3_000_000), Some(2.0));
        assert_eq!(
            run(
                House {
                    current: -1,
                    ..house(0)
                },
                5_000_001
            ),
            Some(5.0)
        );
        assert_eq!(
            run(
                House {
                    current: 10_000_000,
                    ..house(1)
                },
                1
            ),
            Some(0.0)
        );
        assert_eq!(run(house(0), u64::MAX), None);
    }
    #[test]
    #[should_panic(expected = "UnknownPdi")]
    fn distinct_out_of_range() {
        let _ = invoke(&[], Some(1), Some(3), &[0; 20], 1);
    }
}
