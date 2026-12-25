//! A running TWAP of a perpetual asset and the record that shows it to a user.
use crate::perp_meta::Meta;

pub type User = [u8; 20];

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Request {
    pub asset: usize,
    pub sz: u64,
    pub seconds: f64,
    pub limit_px: u64,
    pub reduce_only: bool,
    pub randomize: bool,
    pub is_buy: bool,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Running {
    pub request: Request,
    pub time: u64,
    pub executed_sz: u64,
    pub executed_ntl: u64,
    pub cloid: [u8; 20],
    pub user: User,
}
const _: [(); 0x54] = [(); std::mem::offset_of!(Running, user)];

/// Fields in the order of the literal below; `limit_px` stands first in memory because its niche is the largest.
pub struct Record {
    pub coin: String,
    pub user: User,
    pub is_buy: bool,
    pub sz: f64,
    pub executed_sz: f64,
    pub executed_ntl: f64,
    pub minutes: u64,
    pub reduce_only: bool,
    pub randomize: bool,
    pub time: u64,
    pub trigger: Option<(f64, bool)>,
    pub limit_px: Option<f64>,
}
const _: [(); 0x78] = [(); std::mem::size_of::<Record>()];

/// A duration in milliseconds, made from seconds by rounding and clamping.
struct Millis(u64);

impl Millis {
    fn new(seconds: f64) -> Self {
        let ms = (seconds * 1000.).round();
        let max = u64::MAX as f64;
        let ms = if !ms.is_finite() {
            0.
        } else if ms < 0. || ms > max {
            ms.clamp(0., max)
        } else {
            ms
        };
        Self(ms as u64)
    }
    fn minutes(self) -> u64 {
        self.0 / 60_000
    }
}

fn ntl_to_f64(ntl: u64) -> f64 {
    ntl as f64 / 1e6
}

/// The zero test stands outside of `sz_to_f64`: a size of zero needs no metadata.
fn sz_to_f64(meta: &Meta, asset: usize, sz: u64) -> f64 {
    if sz == 0 {
        0.
    } else {
        meta.sz_to_f64(asset, sz)
    }
}

#[inline(never)]
pub fn running_record(running: &Running, meta: &Meta) -> Record {
    let Running {
        request: Request { asset, sz, is_buy, reduce_only, seconds, randomize, limit_px },
        time,
        user,
        executed_sz,
        executed_ntl,
        ..
    } = *running;
    Record {
        coin: meta.name(asset),
        user,
        is_buy,
        sz: sz_to_f64(meta, asset, sz),
        executed_sz: sz_to_f64(meta, asset, executed_sz),
        minutes: Millis::new(seconds).minutes(),
        executed_ntl: ntl_to_f64(executed_ntl),
        reduce_only,
        randomize,
        time,
        trigger: None,
        limit_px: (limit_px != 0).then(|| meta.px_to_f64(asset, limit_px)),
    }
}
