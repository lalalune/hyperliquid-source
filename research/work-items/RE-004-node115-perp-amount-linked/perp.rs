#[repr(C)]
pub struct Row {
    name: String,
    opaque: [u8; 5],
    decimals: u8,
    pad: [u8; 2],
}
#[repr(C)]
pub struct Meta {
    rows: Vec<Row>,
    reserved: [usize; 7],
    pdi: usize,
    // The position lookup starts at +0x60 beyond this prefix.
    reserved_tail: usize,
}
#[rustfmt::skip]
#[path = "l1/src/perp_meta.rs"]
mod perp_meta;
fn get(m: &Meta, index: usize) -> Option<&Row> {
    if index / 10000 != m.pdi {
        return None;
    }
    m.rows.get(index % 10000)
}
// Only the forwardable tag range and payload extent are modeled.
#[repr(u16)]
#[derive(Debug, PartialEq)]
pub enum Error {
    First = 0,
    InvalidSize = 106,
    InvalidReduction = 211,
    Misc([u128; 6]) = 417,
}
#[repr(C)]
pub struct Request {
    bounds: Option<Bounds>,
    pair: usize,
    size: u64,
    minutes: u64,
    side: bool,
    reduce: bool,
    random: bool,
}
#[repr(C)]
pub struct Bounds(Option<(String, u8)>, Option<String>);
#[repr(C)]
pub struct Output {
    bound: Option<(u64, bool)>,
    pair: usize,
    size: u64,
    duration: f64,
    value: u64,
    reduce: bool,
    random: bool,
    side: bool,
}
#[cfg(not(test))]
extern "Rust" {
    fn position(meta: &Meta, user: &[u8; 20], pair: usize) -> i64;
    fn ext_margin(
        g: &Bounds,
        pair: usize,
        side: bool,
        reference: u64,
        meta: &Meta,
    ) -> Result<(u64, Option<(u64, bool)>), Error>;
}
/// # Safety
/// Requires compatible Rust ABI implementations of position and ext_margin.
#[no_mangle]
pub unsafe fn check(
    r: &Request,
    user: &[u8; 20],
    reference: u64,
    state: &Meta,
) -> Result<Output, Error> {
    let pair = r.pair;
    let size = r.size;
    let side = !r.side;
    let reduce = r.reduce;
    let minutes = r.minutes;
    let random = r.random;
    let places = state.info(pair).decimals;
    let Some(scale) = 8u8
        .checked_sub(places)
        .and_then(|n| 10u64.checked_pow(n.into()))
    else {
        return Err(Error::InvalidSize);
    };
    if size % scale != 0 {
        return Err(Error::InvalidSize);
    }
    let size = size / scale;
    if reduce {
        let pos = position(state, user, pair);
        if pos == 0 || (pos > 0) == !side || size > pos.unsigned_abs() {
            return Err(Error::InvalidReduction);
        }
    }
    let (value, bound) = match r.bounds.as_ref() {
        None => (0, None),
        Some(b) => margin(b, pair, side, reference, state)?,
    };
    let duration = minutes as f64 * 60.;
    let duration = if duration.is_finite() { duration } else { 0. };
    Ok(Output {
        bound,
        pair,
        size,
        duration,
        value,
        reduce,
        random,
        side,
    })
}

#[inline(never)]
unsafe fn margin(
    g: &Bounds,
    pair: usize,
    side: bool,
    reference: u64,
    meta: &Meta,
) -> Result<(u64, Option<(u64, bool)>), Error> {
    ext_margin(g, pair, side, reference, meta)
}

// Synthetic position and bounds hooks. The final key byte records whether
// this case permits a position call.
#[cfg(test)]
unsafe fn position(_: &Meta, user: &[u8; 20], pair: usize) -> i64 {
    assert_eq!(pair, 10000);
    assert_eq!(user[19], 1);
    i64::from_le_bytes(user[..8].try_into().unwrap())
}

#[cfg(test)]
unsafe fn ext_margin(
    _: &Bounds,
    pair: usize,
    side: bool,
    reference: u64,
    _: &Meta,
) -> Result<(u64, Option<(u64, bool)>), Error> {
    assert_eq!(pair, 10000);
    match reference {
        0 => panic!("unexpected bounds call"),
        1 => Err(Error::Misc([123; 6])),
        _ => Ok((reference, Some((17, side)))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Request, Meta) {
        (
            Request {
                bounds: None,
                pair: 10000,
                size: 30,
                minutes: 2,
                side: false,
                reduce: false,
                random: true,
            },
            Meta {
                rows: vec![Row {
                    name: String::new(),
                    opaque: [0; 5],
                    decimals: 7,
                    pad: [0; 2],
                }],
                reserved: [0; 7],
                pdi: 1,
                reserved_tail: 0,
            },
        )
    }
    fn run(r: &Request, m: &Meta, pos: Option<i64>, reference: u64) -> Result<Output, Error> {
        let mut key = [0; 20];
        if let Some(n) = pos {
            key[..8].copy_from_slice(&n.to_le_bytes());
            key[19] = 1;
        }
        unsafe { check(r, &key, reference, m) }
    }
    #[test]
    fn exact_units() {
        let (mut r, mut m) = fixture();
        for d in 0..=8 {
            m.rows[0].decimals = d;
            let unit = 10u64.pow((8 - d).into());
            r.size = unit * 3;
            let out = run(&r, &m, None, 0).unwrap();
            assert_eq!(
                (out.size, out.pair, out.duration, out.bound, out.value),
                (3, 10000, 120., None, 0)
            );
            assert!(out.random && out.side && !out.reduce);
            if unit > 1 {
                r.size -= 1;
                assert_eq!(run(&r, &m, None, 0).err(), Some(Error::InvalidSize));
            }
        }
        r.size = u64::MAX;
        r.minutes = u64::MAX;
        let out = run(&r, &m, None, 0).unwrap();
        assert_eq!(out.size, u64::MAX);
        assert_eq!(out.duration, 60. * (1u128 << 64) as f64);
    }
    #[test]
    fn precision_before_reduction_and_bounds() {
        let (mut r, mut m) = fixture();
        r.reduce = true;
        r.bounds = Some(Bounds(None, None));
        for d in [9, 255, 0] {
            m.rows[0].decimals = d;
            assert_eq!(run(&r, &m, None, 0).err(), Some(Error::InvalidSize));
        }
        m.rows[0].decimals = 7;
        assert_eq!(run(&r, &m, Some(2), 0).err(), Some(Error::InvalidReduction));
    }
    #[test]
    fn signed_limits() {
        let (mut r, mut m) = fixture();
        r.reduce = true;
        for side in [false, true] {
            r.side = side;
            let sign = if side { -1 } else { 1 };
            for pos in [0, -3 * sign, 2 * sign] {
                assert_eq!(
                    run(&r, &m, Some(pos), 0).err(),
                    Some(Error::InvalidReduction)
                );
            }
            let out = run(&r, &m, Some(3 * sign), 0).unwrap();
            assert!(out.reduce && out.side != side);
        }
        m.rows[0].decimals = 8;
        r.size = 1 << 63;
        assert_eq!(run(&r, &m, Some(i64::MIN), 0).unwrap().size, r.size);
        r.size += 1;
        assert_eq!(
            run(&r, &m, Some(i64::MIN), 0).err(),
            Some(Error::InvalidReduction)
        );
        r.size = 0;
        assert!(run(&r, &m, Some(-1), 0).is_ok());
        assert_eq!(run(&r, &m, Some(0), 0).err(), Some(Error::InvalidReduction));
    }
    #[test]
    fn forward_bounds() {
        let (mut r, m) = fixture();
        r.bounds = Some(Bounds(None, None));
        assert_eq!(run(&r, &m, None, 1).err(), Some(Error::Misc([123; 6])));
        let out = run(&r, &m, None, 3).unwrap();
        assert_eq!((out.bound, out.value), (Some((17, true)), 3));
    }
    #[test]
    fn require_row() {
        let (mut r, m) = fixture();
        for pair in [0, 10001, 20000, usize::MAX] {
            r.pair = pair;
            assert!(std::panic::catch_unwind(|| run(&r, &m, None, 0)).is_err());
        }
    }
}
