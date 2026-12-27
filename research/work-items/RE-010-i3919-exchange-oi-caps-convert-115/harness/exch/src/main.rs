#![forbid(unsafe_code)]
#![allow(dead_code)]

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use base_l1map::{finite_clamp, L1Map};
use ext::*;
use std::hint::black_box;

pub struct SimAux;

#[repr(C)]
pub struct LiveAux(pub [u8; 0xb70]);

#[repr(C)]
pub struct Exchange<A> {
    pub a: [u8; 0x7c0],
    pub aux: A,
    pub perp_dexs: PerpDexs,
    pub z: [u8; 0x100],
}

pub mod parse {
    use super::*;

    impl<A> Exchange<A> {
        pub fn perp(&self, coin: &Unval<String>) -> Result<(&PerpDex, u64), L1Error> {
            let name = coin.validate()?;
            let dex = self.perp_dexs.by_symbol(name)?;
            let asset = coin_to_perp(name, dex)?;
            Ok((dex, asset))
        }
    }
}

pub mod action {
    use super::*;

    impl<A> Exchange<A> {
        #[inline(never)]
        pub fn convert_oi_caps(
            &self,
            caps: L1Map<Unval<String>, Option<Unval<u64>>>,
        ) -> Result<L1Map<u64, Option<u64>>, L1Error> {
            let mut res = L1Map::new();
            for (coin, cap) in caps {
                let (perp_dex, asset) = self.perp(&coin)?;
                let cap = if let Some(cap) = cap {
                    let cap = cap.validate()?;
                    if cap < 1_000_000 {
                        return Err(L1Error::Custom("Open interest cap too low".to_owned()));
                    }
                    if current_oi(perp_dex, asset).is_none_or(|cur_oi| {
                        (cap as i64)
                            < (finite_clamp(cur_oi as f64 * 0.5, i64::MIN as f64, i64::MAX as f64)
                                as i64)
                    }) {
                        return Err(L1Error::Custom(
                            "Open interest cap must be at least half of the current open interest"
                                .to_owned(),
                        ));
                    }
                    Some(cap)
                } else {
                    None
                };
                res.insert(asset, cap);
            }
            Ok(res)
        }
    }
}

pub fn get<T>(x: usize) -> T {
    let mut v: Vec<T> = black_box(Vec::new());
    v.swap_remove(x)
}

#[inline(never)]
pub fn consume_res(m: L1Map<u64, Option<u64>>) {
    for (k, v) in m {
        black_box((k, v));
    }
}

#[inline(never)]
pub fn run_sim(
    m: &Exchange<SimAux>,
    caps: L1Map<Unval<String>, Option<Unval<u64>>>,
) -> Result<L1Map<u64, Option<u64>>, L1Error> {
    m.convert_oi_caps(caps)
}

#[inline(never)]
pub fn run_live(
    l: &Exchange<LiveAux>,
    caps: L1Map<Unval<String>, Option<Unval<u64>>>,
) -> Result<L1Map<u64, Option<u64>>, L1Error> {
    l.convert_oi_caps(caps)
}

fn main() {
    let n = std::env::args().count();
    black_box(find_char(&get::<String>(n), black_box('a')));
    consume_res(get(n));
    let _ = black_box(run_sim(&get::<Vec<Exchange<SimAux>>>(n)[0], get(n)));
    let _ = black_box(run_live(&get::<Vec<Exchange<LiveAux>>>(n)[0], get(n)));
}
