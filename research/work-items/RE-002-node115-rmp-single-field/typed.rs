#![forbid(unsafe_code)]
#![allow(unused_variables)]
mod order;
#[cfg(record)]
mod side;
mod wave;
use order::*;
use std::hint::black_box;

#[inline(never)]
pub fn exercise(input: [u64; 7]) {
    wave::run_all(black_box(b"\x90"));
    let row = TwapState {
        u: Address([0; 20]),
        #[cfg(record)]
        s: TwapSpec {
            r: false,
            R: false,
            a: Asset(1),
            s: Direction(Side::Ask),
            z: Quantity(input[0]),
            d: 1.0,
            sp: None,
        },
        #[cfg(simple)]
        s: TwapSpec {
            r: false,
            R: false,
            a: 1,
            s: Side::Ask,
            z: input[0],
            d: 1.0,
            sp: None,
        },
        t: input[1] as usize,
        n: Time([0; 3]),
        e: Executed(input[3]),
        E: input[4],
        S: ExecSz(input[5]),
    };
    let _ = black_box(rmp_serde::to_vec_named(black_box(&row)));
    let _ = black_box(rmp_serde::to_vec(black_box(&row)));
    let order = TwapOrder {
        u: row.u,
        t: TwapInner { a: true, p: 1 },
        s: row.s,
        T: 2,
    };
    let _ = black_box(rmp_serde::to_vec_named(black_box(&order)));
    let _ = black_box(rmp_serde::to_vec(black_box(&order)));

    {
        #[derive(serde::Serialize)]
        struct Sizes {
            a: u64,
            b: u64,
            c: u64,
            d: u64,
            e: u64,
            f: u64,
            g: u64,
        }
        let x = Sizes {
            a: 1,
            b: 2,
            c: 3,
            d: 4,
            e: 5,
            f: 6,
            g: 7,
        };
        let _ = black_box(rmp_serde::to_vec_named(black_box(&x)));
        let _ = black_box(rmp_serde::to_vec(black_box(&x)));
    }
}
