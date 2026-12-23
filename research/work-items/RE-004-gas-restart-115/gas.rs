use std::num::NonZeroU64;

static POW: [f64; 256] = {
    let mut p = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        p[i] = p[i - 1] * 10.;
        i += 1;
    }
    p
};
#[repr(C)]
pub struct State {
    amount: Option<u64>,
    period: NonZeroU64,
    last: u64,
    multiplier: u64,
    value: u64,
    asset: usize,
    default: u64,
    pending: Option<[u8; 4]>,
    previous: Option<[u8; 4]>,
}
#[repr(C)]
pub struct Meta([u64; 3], Vec<[u8; 344]>);
#[repr(C)]
pub struct Context<'a>(&'a Meta, &'a [u32; 3]);
#[repr(C)]
pub struct Row(usize, Option<[u8; 4]>, Option<f64>);
#[repr(C)]
struct Decision(&'static str, f64, f64, bool);
#[repr(C)]
struct Args<'a>(&'a mut u64, &'a mut Option<u64>, &'a u64, &'a u64);
#[inline(never)]
fn dispatch(d: Decision, a: Args) -> bool {
    if d.3 {
        match a.1.take() {
            Some(n) => {
                if let Some(v) = n.checked_mul(*a.2) {
                    *a.0 = v
                }
            }
            None => *a.0 = *a.3,
        }
    }
    if d.3 {
        observe(&d)
    }
    d.3
}
#[unsafe(no_mangle)]
pub fn restart(ctx: &&Context, token: usize, s: &mut State) -> Option<Row> {
    let now = ctx.1;
    let scale = s
        .amount
        .map(|n| n as f64 / POW[ctx.0.token(s.asset)[73] as usize]);
    let bucket = ms(*now).max(0) as u64 / s.period;
    let changed = bucket > s.last;
    if changed {
        s.last = bucket
    }
    if !dispatch(
        Decision("gas_auction_restart", 0.01, 0.05, changed),
        Args(&mut s.value, &mut s.amount, &s.multiplier, &s.default),
    ) {
        return None;
    }
    s.previous = s.pending.take();
    Some(Row(token, s.previous, scale))
}

#[inline]
fn ms([packed, seconds, nanos]: [u32; 3]) -> i64 {
    let mut y = ((packed as i32) >> 13) - 1;
    let mut days = 0;
    if y < 0 {
        let cycles = 1 - y / 400;
        y += 400 * cycles;
        days -= 146097 * cycles
    }
    days += ((packed >> 4) & 511) as i32;
    let leap = (y * 1461) >> 2;
    let c = y / 100;
    let years = days + leap - c + (c >> 2);
    let t = (years - 719163) as i64 * 86400 + seconds as i64;
    (nanos / 1000000) as i64 + t * 1000
}
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn observe(d: &Decision);
}
#[cfg(test)]
fn observe(d: &Decision) {
    assert_eq!(
        (d.0, d.1, d.2, d.3),
        ("gas_auction_restart", 0.01, 0.05, true)
    );
}
#[cfg(test)]
mod controls;
#[path = "l1/src/spot_meta.rs"]
mod spot_meta;
