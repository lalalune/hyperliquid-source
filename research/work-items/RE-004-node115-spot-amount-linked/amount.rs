#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
// Only the forwardable tag range and payload extent are modeled.
#[repr(u16)]
#[derive(Debug, PartialEq)]
pub enum Error {
    First = 0,
    Unsupported = 211,
    Misc([u128; 6]) = 417,
}
#[repr(C)]
pub struct Request {
    bounds: Option<Bounds>,
    pair: usize,
    size: u64,
    minutes: u64,
    side: bool,
    other: bool,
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
    other: bool,
    random: bool,
    side: bool,
}
#[cfg(not(test))]
extern "Rust" {
    fn ext_divisor(amount: u64, pair: usize, meta: &SpotMeta) -> Result<u64, Error>;
    fn ext_margin(
        g: &Bounds,
        pair: usize,
        side: bool,
        reference: u64,
        meta: &SpotMeta,
    ) -> Result<(u64, Option<(u64, bool)>), Error>;
}
/// # Safety
/// Requires compatible Rust ABI implementations of ext_divisor and ext_margin.
#[no_mangle]
pub unsafe fn check(
    r: &Request,
    user: &Address,
    reference: u64,
    state: &SpotClearinghouse,
) -> Result<Output, Error> {
    let pair = r.pair;
    let size = r.size;
    let side = !r.side;
    let other = r.other;
    let minutes = r.minutes;
    let random = r.random;
    let size = divisor(size, pair, &state.meta)?;
    if other {
        let usr = state.user_states.get(user).unwrap_or(&DEFAULT_STATE);
        let _totals = {
            let ids = state.meta.spot_infos[pair].tokens;
            lookup(&ids, usr)
        };
        return Err(Error::Unsupported);
    }

    let (value, bound) = match r.bounds.as_ref() {
        None => (0, None),
        Some(b) => margin(b, pair, side, reference, &state.meta)?,
    };
    let duration = minutes as f64 * 60.;
    let duration = if duration.is_finite() { duration } else { 0. };
    Ok(Output {
        bound,
        pair,
        size,
        duration,
        value,
        other,
        random,
        side,
    })
}

#[inline(never)]
unsafe fn divisor(amount: u64, pair: usize, meta: &SpotMeta) -> Result<u64, Error> {
    ext_divisor(amount, pair, meta)
}

#[inline(never)]
unsafe fn margin(
    g: &Bounds,
    pair: usize,
    side: bool,
    reference: u64,
    meta: &SpotMeta,
) -> Result<(u64, Option<(u64, bool)>), Error> {
    ext_margin(g, pair, side, reference, meta)
}

#[inline(never)]
fn lookup(tokens: &[usize; 2], usr: &SpotUserState) -> [u64; 2] {
    tokens.map(|t| usr.balances.get(&t).map_or(0, |b| b.total_wei))
}

#[cfg(test)]
unsafe fn ext_divisor(n: u64, _: usize, _: &SpotMeta) -> Result<u64, Error> {
    if n % 10 != 0 {
        Err(Error::Misc([17; 6]))
    } else {
        Ok(n / 10)
    }
}
#[cfg(test)]
unsafe fn ext_margin(
    _: &Bounds,
    pair: usize,
    side: bool,
    reference: u64,
    _: &SpotMeta,
) -> Result<(u64, Option<(u64, bool)>), Error> {
    assert_eq!(pair, 0);
    if reference == 0 {
        Err(Error::Misc([19; 6]))
    } else {
        Ok((reference, Some((42, side))))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn input() -> (Request, SpotClearinghouse) {
        (
            Request {
                bounds: None,
                pair: 0,
                size: 30,
                minutes: 5,
                side: false,
                other: false,
                random: true,
            },
            SpotClearinghouse {
                head: [0; 2],
                meta: SpotMeta {
                    spot_infos: vec![SpotInfo {
                        tokens: [2, 4],
                        rest: [0; 2],
                    }],
                },
                mid: [0; 0x370 - 0x28],
                user_states: IndexMap::new(),
            },
        )
    }
    fn run(r: &Request, s: &SpotClearinghouse, reference: u64) -> Result<Output, Error> {
        unsafe { check(r, &Address([1; 20]), reference, s) }
    }
    #[test]
    fn direct() {
        let (mut r, s) = input();
        let v = run(&r, &s, 0).unwrap();
        assert_eq!(
            (v.bound, v.pair, v.size, v.duration, v.value),
            (None, 0, 3, 300., 0)
        );
        assert!(v.side && v.random && !v.other);
        r.minutes = u64::MAX;
        r.side = true;
        let v = run(&r, &s, 0).unwrap();
        assert_eq!(v.duration, 60. * (u64::MAX as f64));
        assert!(!v.side);
    }
    #[test]
    fn bounds() {
        let (mut r, s) = input();
        r.bounds = Some(Bounds(None, None));
        assert_eq!(run(&r, &s, 0).err(), Some(Error::Misc([19; 6])));
        let v = run(&r, &s, 11).unwrap();
        assert_eq!((v.value, v.bound), (11, Some((42, true))));
        r.side = true;
        assert_eq!(run(&r, &s, 11).unwrap().bound, Some((42, false)));
    }
    #[test]
    fn rejected() {
        let (mut r, mut s) = input();
        r.other = true;
        r.bounds = Some(Bounds(None, None));
        assert_eq!(run(&r, &s, 0).err(), Some(Error::Unsupported));
        let mut u = SpotUserState::default();
        u.balances = Map::Small(VecDeque::from([(
            4,
            TokenBalance {
                total_wei: 51,
                ..Default::default()
            },
        )]));
        assert_eq!(lookup(&[2, 4], &u), [0, 51]);
        s.user_states.insert(Address([1; 20]), u);
        assert_eq!(run(&r, &s, 0).err(), Some(Error::Unsupported));
        r.size = 31;
        r.pair = 1;
        assert_eq!(run(&r, &s, 0).err(), Some(Error::Misc([17; 6])));
    }
    #[test]
    #[should_panic]
    fn invalid_pair() {
        let (mut r, s) = input();
        r.other = true;
        r.pair = 1;
        let _ = run(&r, &s, 0);
    }
}
