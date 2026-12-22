#![forbid(unsafe_code)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Asset {
    Perp(usize),
    Spot(usize),
}
use Asset::*;
#[repr(C)]
pub struct Meta {
    spots: Vec<[usize; 4]>,
    opaque: [usize; 6],
    outcomes: Outcomes,
}
#[repr(C)]
pub struct Outcomes([usize; 9]);
#[derive(Clone, Copy)]
pub enum Side {
    Yes,
    No,
}
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Error {
    Missing = 2,
    Invalid = 4,
}
#[cfg(not(test))]
#[inline(never)]
pub fn side_of(m: &Outcomes, k: usize) -> Result<Option<(usize, Side)>, Error> {
    std::hint::black_box((m, k));
    std::hint::black_box(Ok(None))
}
const BASE: usize = 100_000_000;
fn add(a: usize, b: usize) -> usize {
    let (n, overflow) = a.overflowing_add(b);
    if overflow {
        a.saturating_add(b)
    } else {
        n
    }
}
fn decode(n: usize) -> Asset {
    if n >= BASE {
        Spot(n)
    } else if n < 10000 {
        Perp(n)
    } else if n < 110000 {
        Spot(n - 10000)
    } else {
        Perp(n - 100000)
    }
}
#[inline(never)]
pub fn encode(a: Asset, m: &Meta) -> u32 {
    let mapped = match a {
        Spot(i) => {
            let token = m.spots[i][0];
            match side_of(&m.outcomes, token) {
                Ok(Some((key, side))) => {
                    Spot(add(add(key.saturating_mul(10), side as usize), BASE))
                }
                _ => a,
            }
        }
        _ => a,
    };
    let n = match mapped {
        Spot(i) if i >= BASE => i,
        Spot(i) => i + 10000,
        Perp(i) if i < 10000 => i,
        Perp(i) => match i.checked_add(100000) {
            Some(x) => x,
            None => return u32::MAX,
        },
    };
    if mapped != decode(n) {
        return u32::MAX;
    }
    if n > u32::MAX as usize {
        return u32::MAX;
    }
    if decode(n as u32 as usize) != mapped {
        return u32::MAX;
    }
    n as u32
}

// Controlled substitutes for the out-of-line token lookup, indexed by row[0].
#[cfg(test)]
fn side_of(m: &Outcomes, k: usize) -> Result<Option<(usize, Side)>, Error> {
    match k {
        0 => Ok(None),
        1 => Ok(Some((m.0[0], Side::Yes))),
        2 => Ok(Some((m.0[0], Side::No))),
        _ => Err(Error::Invalid),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn meta(key: usize) -> Meta {
        Meta {
            spots: vec![[0; 4], [1; 4], [2; 4], [3; 4]],
            opaque: [0; 6],
            outcomes: Outcomes([key; 9]),
        }
    }
    #[test]
    fn perp_ranges() {
        let m = meta(0);
        for (i, r) in [
            (0, 0),
            (9999, 9999),
            (10000, 110000),
            (99899999, 99999999),
            (99900000, u32::MAX),
            (usize::MAX - 100000, u32::MAX),
            (usize::MAX - 99999, u32::MAX),
        ] {
            assert_eq!(encode(Perp(i), &m), r);
        }
    }
    #[test]
    fn spot_overlap() {
        let mut m = meta(0);
        m.spots.resize(100001, [0; 4]);
        for (i, r) in [(0, 10000), (3, 10003), (99999, 109999), (100000, u32::MAX)] {
            assert_eq!(encode(Spot(i), &m), r);
        }
    }
    #[test]
    fn outcomes() {
        for (key, expected) in [
            (0, 100000000),
            (419496729, 4294967290),
            (419496730, u32::MAX),
            (usize::MAX / 10, u32::MAX),
            (usize::MAX, u32::MAX),
        ] {
            let m = meta(key);
            assert_eq!(encode(Spot(1), &m), expected);
            assert_eq!(encode(Spot(2), &m), expected.saturating_add(1));
        }
    }
    #[test]
    #[should_panic(expected = "index out of bounds")]
    fn bad_row() {
        encode(Spot(4), &meta(0));
    }
}
