#![forbid(unsafe_code)]
use exchange::*;
use l1::*;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn dummy_action() -> TwapAction {
    TwapAction {
        asset: black_box(0),
        is_buy: black_box(true),
        sz: black_box(10),
        duration_mins: black_box(30),
        reduce_only: black_box(false),
        randomize: black_box(false),
        opt_pair: OptPairOptStr(if black_box(true) {
            Some(PairOptStr {
                a: if black_box(true) { Some(String::from("a")) } else { None },
                pad: 0,
                b: if black_box(true) { Some(String::from("b")) } else { None },
            })
        } else {
            None
        }),
    }
}

fn main() {
    let mut exm = Box::new(ExM {
        pre_spot: [0; 0x90],
        spot_meta: SpotMeta { pad: [0; 0x40] },
        mid: [0; 0x7c0 - 0x90 - 0x40],
        perp_dexs: PerpDexs(Vec::new()),
        tail: [0; 0x42ac - 0x7c0 - 24],
        spot_disabled: false,
    });
    let mut exl = Box::new(ExL {
        pre_spot: [0; 0x90],
        spot_meta: SpotMeta { pad: [0; 0x40] },
        mid: [0; 0x1330 - 0x90 - 0x40],
        perp_dexs: PerpDexs(Vec::new()),
        tail: [0; 0x4e1c - 0x1330 - 24],
        spot_disabled: false,
    });
    let u = User([0; 20]);
    let f1: fn(&mut ExM, &User, TwapAction) -> Result<u64, L1Err> = black_box(add_twap_2c2e230);
    let f2: fn(&mut ExM, &User, TwapAction) -> Result<u64, L1Err> = black_box(add_twap_556caa0);
    let f3: fn(&mut ExL, &User, TwapAction) -> Result<u64, L1Err> = black_box(add_twap_556d0b0);
    let _ = black_box(f1(&mut exm, &u, dummy_action()));
    let _ = black_box(f2(&mut exm, &u, dummy_action()));
    let _ = black_box(f3(&mut exl, &u, dummy_action()));
}
