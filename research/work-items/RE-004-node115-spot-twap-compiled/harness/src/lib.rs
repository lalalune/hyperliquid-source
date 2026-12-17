//! RE-004 #3908. Spot views from #115. Only the accessed prefixes are represented.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Meta {
    pairs: Vec<[usize; 4]>,
    tokens: Vec<[u8; 344]>,
    rest: [usize; 3],
    outcomes: u64,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Request {
    pair: usize,
    lots: u64,
    seconds: f64,
    price: u64,
    reduce: bool,
    random: bool,
    side: bool,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Trigger {
    level: u64,
    above: bool,
    request: Request,
    time: u64,
    user: [u8; 20],
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Running {
    request: Request,
    time: u64,
    executed: u64,
    notional: u64,
    rest: [u8; 20],
    user: [u8; 20],
}
#[allow(dead_code)]
pub struct View {
    key: Vec<u8>,
    user: [u8; 20],
    side: bool,
    size: f64,
    done: f64,
    usd: f64,
    minutes: u64,
    reduce: bool,
    random: bool,
    time: u64,
    trigger: Option<(f64, bool)>,
    limit: Option<f64>,
}
#[repr(u8)]
pub enum Error {
    Missing = 2,
    Invalid = 4,
}
extern "Rust" {
    fn lookup(outcomes: &u64, token: usize) -> Result<Option<(u64, bool)>, Error>;
}
fn add(a: u64, b: u64) -> u64 {
    let (x, o) = a.overflowing_add(b);
    if o {
        a.saturating_add(b)
    } else {
        x
    }
}
#[inline(always)]
fn key(m: &Meta, index: usize) -> Vec<u8> {
    let token = m.pairs[index][0];
    // SAFETY: the sibling probe defines this exact Rust ABI. The lookup is opaque.
    let id = match unsafe { lookup(&m.outcomes, token) } {
        Ok(Some((n, s))) => add(add(n.saturating_mul(10), s as u64), 100_000_000),
        _ => index as u64,
    };
    name(id)
}
#[inline(always)]
fn name(id: u64) -> Vec<u8> {
    if id == 0 {
        lit::purr().to_owned().into_bytes()
    } else if id < 100_000_000 {
        format!("{}{}", '@', id).into_bytes()
    } else {
        format!("{}{}", '#', id - 100_000_000).into_bytes()
    }
}
const POW: [f64; 256] = {
    let mut p = [1.; 256];
    let mut i = 1;
    while i < 256 {
        p[i] = p[i - 1] * 10.;
        i += 1;
    }
    p
};
fn token(m: &Meta, index: usize) -> &[u8; 344] {
    m.tokens.get(index).unwrap()
}
fn amount(m: &Meta, index: usize, n: u64) -> f64 {
    if n == 0 {
        0.
    } else {
        let exp = token(m, m.pairs[index][0])[72];
        n as f64 / POW[exp as usize]
    }
}
fn price(m: &Meta, index: usize, n: u64) -> f64 {
    let pair = &m.pairs[index];
    let exp = token(m, pair[1])[73] - token(m, pair[0])[72];
    n as f64 / POW[exp as usize]
}
fn minutes(t: f64) -> u64 {
    let ms = (t * 1000.).round();
    let max = u64::MAX as f64;
    let val = if !ms.is_finite() {
        0.
    } else if ms < 0. || ms > max {
        ms.clamp(0., max)
    } else {
        ms
    };
    val as u64 / 60000
}
#[no_mangle]
pub fn trigger(s: &Trigger, m: &Meta) -> View {
    let Trigger {
        above,
        level,
        request:
            Request {
                pair,
                side,
                lots,
                reduce,
                seconds,
                random,
                price: limit,
            },
        time,
        user,
    } = *s;
    let key = key(m, pair);
    View {
        key,
        user,
        side,
        size: amount(m, pair, lots),
        done: 0.,
        usd: 0.,
        minutes: minutes(seconds),
        reduce,
        random,
        time,
        trigger: Some((price(m, pair, level), above)),
        limit: (limit != 0).then(|| price(m, pair, limit)),
    }
}
#[no_mangle]
pub fn running(s: &Running, m: &Meta) -> View {
    let Running {
        request:
            Request {
                pair,
                lots,
                side,
                reduce,
                seconds,
                random,
                price: limit,
            },
        time,
        user,
        executed,
        notional,
        ..
    } = *s;
    let key = key(m, pair);
    View {
        key,
        user,
        side,
        size: amount(m, pair, lots),
        done: amount(m, pair, executed),
        usd: notional as f64 / 1e8,
        minutes: minutes(seconds),
        reduce,
        random,
        time,
        trigger: None,
        limit: (limit != 0).then(|| price(m, pair, limit)),
    }
}
pub mod lit {
    pub fn purr() -> &'static str {
        static DEFAULT: &str = "PURR/USDC";
        DEFAULT
    }
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Trigger>() == 88);
    assert!(size_of::<Running>() == 104);
    assert!(offset_of!(Meta, outcomes) == 72);
    assert!(offset_of!(Running, user) == 84);
    assert!(size_of::<View>() == 120);
    assert!(offset_of!(View, limit) == 0);
    assert!(offset_of!(View, key) == 16);
    assert!(offset_of!(View, trigger) == 40);
    assert!(offset_of!(View, size) == 56);
    assert!(offset_of!(View, minutes) == 80);
    assert!(offset_of!(View, user) == 96);
};
