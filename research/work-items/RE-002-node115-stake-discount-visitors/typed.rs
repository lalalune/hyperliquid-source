#![forbid(unsafe_code)]
#![allow(dead_code)]

use serde::Deserialize;
use std::hint::black_box;

#[derive(Deserialize)]
struct New<T>(T);

#[derive(Deserialize)]
struct StakeDiscount {
    #[serde(alias = "boms_staked", alias = "bps_of_max_supply_staked")]
    boms: New<f64>,
    discount: New<f64>,
}

#[cfg(second)]
mod io_usage {
    use std::{hint::black_box, io};
    type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;

    trait Consume {
        fn single<T>(&mut self, err: io::Error);
        fn pair<T>(&mut self, pair: [io::Error; 2]);
    }
    impl Consume for Reader {
        #[inline(never)]
        fn single<T>(&mut self, err: io::Error) {
            black_box(size_of::<T>());
            drop(err)
        }
        #[inline(never)]
        fn pair<T>(&mut self, pair: [io::Error; 2]) {
            black_box(size_of::<T>());
            drop(pair)
        }
    }
    pub fn exercise() {
        black_box([
            Reader::single::<u8> as *const (),
            Reader::pair::<u8> as *const (),
        ]);
    }
}

#[inline(never)]
pub fn exercise(input: &str) {
    #[cfg(second)]
    io_usage::exercise();
    #[cfg(any(first, third))]
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(_));
    others(input);
    let _ = black_box(serde_json::from_str::<Vec<StakeDiscount>>(input));
}

#[derive(Deserialize)]
struct Range {
    start: New<f64>,
    end: New<f64>,
}
#[derive(Deserialize)]
struct Row {
    name: String,
    value: New<f64>,
}
#[derive(Deserialize)]
struct Number {
    first: f64,
    second: f64,
}
#[inline(never)]
pub fn others(input: &str) {
    let _ = black_box(serde_json::from_str::<Range>(input));
    let _ = black_box(serde_json::from_str::<Row>(input));
    let _ = black_box(serde_json::from_str::<Number>(input));
    let _ = black_box(serde_json::from_str::<serde::de::IgnoredAny>(input));
}
