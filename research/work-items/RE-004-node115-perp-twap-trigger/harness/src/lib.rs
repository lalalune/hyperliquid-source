#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
pub struct Row {
    name: String,
    other: [u8; 5],
    decimals: u8,
    pad: [u8; 2],
}
#[repr(C)]
pub struct Meta {
    rows: Vec<Row>,
    reserved: [usize; 7],
    pdi: usize,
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
#[allow(dead_code)]
pub struct View {
    key: String,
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
const POW: [f64; 256] = {
    let mut p = [1.; 256];
    let mut i = 1;
    while i < 256 {
        p[i] = p[i - 1] * 10.;
        i += 1;
    }
    p
};

fn get(m: &Meta, index: usize) -> Option<&Row> {
    if index / 10000 != m.pdi {
        return None;
    }
    m.rows.get(index % 10000)
}
fn key(m: &Meta, index: usize) -> String {
    get(m, index).map(|r| r.name.clone()).unwrap_or_default()
}
pub mod rows {
    use super::*;
    pub fn row(m: &Meta, index: usize) -> &Row {
        get(m, index).unwrap()
    }
}
use rows::row;
fn amount(m: &Meta, index: usize, n: u64) -> f64 {
    if n == 0 {
        0.
    } else {
        let exp = row(m, index).decimals;
        n as f64 / POW[exp as usize]
    }
}
pub mod prices {
    use super::*;
    pub fn price(m: &Meta, index: usize, n: u64) -> f64 {
        let exp = 6 - row(m, index).decimals;
        n as f64 / POW[exp as usize]
    }
}
use prices::price;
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
        usd: notional as f64 / 1e6,
        minutes: minutes(seconds),
        reduce,
        random,
        time,
        trigger: None,
        limit: (limit != 0).then(|| price(m, pair, limit)),
    }
}
