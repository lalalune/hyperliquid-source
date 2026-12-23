// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alloy_primitives::FixedBytes;
use serde::Deserialize;
use serde_json::{de::StrRead, Deserializer, Error};
fn read<const N: usize>(d: &mut Deserializer<StrRead<'_>>) -> Result<FixedBytes<N>, Error> {
    FixedBytes::deserialize(d)
}
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    #[cfg(io)]
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    std::hint::black_box(read::<32> as *const ());
    {
        fn retain<'a, 'de: 'a>() {
            type D<'s> = Deserializer<StrRead<'s>>;
            std::hint::black_box(u8::deserialize::<&'a mut D<'de>> as fn(&'a mut D<'de>) -> _);
        }
        retain();
    }
    std::hint::black_box(serde_json::from_str::<Vec<u8>> as *const ());
    std::hint::black_box(serde_json::from_str::<Vec<u64>> as *const ());
    std::hint::black_box(serde_json::from_str::<Vec<String>> as *const ());
    std::hint::black_box(serde_json::from_str::<Vec<FixedBytes<32>>> as *const ());
}
