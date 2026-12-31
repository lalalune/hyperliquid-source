#![forbid(unsafe_code)]
#![allow(dead_code)]

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use base_l1map::L1Map;
use ext::*;
use std::cell::Cell;
use std::hint::black_box;

pub struct SimAux;

#[repr(C)]
pub struct LiveAux(pub [u8; 0xb70]);

#[repr(C)]
pub struct Exchange<A> {
    pub a: [u8; 0x7c0],
    pub aux: A,
    pub perp_dexs: PerpDexs,
    pub b: [u8; 0x3ad6],
    pub hip3_no_cross: bool,
    pub _interior_mut: Cell<u8>,
    pub z: [u8; 0xff],
}

const _: () = assert!(core::mem::offset_of!(Exchange<SimAux>, perp_dexs) == 0x7c0);
const _: () = assert!(core::mem::offset_of!(Exchange<SimAux>, hip3_no_cross) == 0x42ae);
const _: () = assert!(core::mem::offset_of!(Exchange<LiveAux>, perp_dexs) == 0x1330);
const _: () = assert!(core::mem::offset_of!(Exchange<LiveAux>, hip3_no_cross) == 0x4e1e);

pub mod parse {
    use super::*;

    impl<A> Exchange<A> {
        pub fn perp(&self, coin: &Unval<String>) -> Result<(&PerpDex, usize), L1Error> {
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
        pub fn convert_margin_modes(
            &self,
            modes: L1Map<Unval<String>, MarginMode>,
        ) -> Result<L1Map<usize, MarginMode>, L1Error> {
            let mut res = L1Map::new();
            for (coin, margin_mode) in modes {
                let (perp_dex, asset) = self.perp(&coin)?;
                if perp_dex.hip3_schema.is_some()
                    && self.hip3_no_cross
                    && margin_mode == MarginMode::Normal
                {
                    return Err(L1Error::Custom("cross margin not supported".to_owned()));
                }
                let asset_info = perp_dex.meta.asset_info(asset);
                if asset_info.margin_mode == MarginMode::Normal && margin_mode != MarginMode::Normal
                {
                    return Err(L1Error::Custom(
                        "Cannot change normal margin mode to strict isolated or no cross margin mode"
                            .to_owned(),
                    ));
                }
                res.insert(asset, margin_mode);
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
pub fn consume_res(m: L1Map<usize, MarginMode>) {
    for (k, v) in m {
        black_box((k, v));
    }
}

#[inline(never)]
pub fn run_sim(
    m: &Exchange<SimAux>,
    modes: L1Map<Unval<String>, MarginMode>,
) -> Result<L1Map<usize, MarginMode>, L1Error> {
    m.convert_margin_modes(modes)
}

#[inline(never)]
pub fn run_live(
    l: &Exchange<LiveAux>,
    modes: L1Map<Unval<String>, MarginMode>,
) -> Result<L1Map<usize, MarginMode>, L1Error> {
    l.convert_margin_modes(modes)
}

fn main() {
    let n = std::env::args().count();
    black_box(find_char(&get::<String>(n), black_box('a')));
    consume_res(get(n));
    let _ = black_box(run_sim(&get::<Vec<Exchange<SimAux>>>(n)[0], get(n)));
    let _ = black_box(run_live(&get::<Vec<Exchange<LiveAux>>>(n)[0], get(n)));
}
