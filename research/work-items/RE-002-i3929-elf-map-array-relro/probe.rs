use small_map::SmallMap;
use std::{collections::BTreeMap, hint::black_box};

#[inline(never)]
fn decode<'a, T: serde::Deserialize<'a>>(input: &'a [u8]) -> Result<T, rmp_serde::decode::Error> {
    rmp_serde::from_slice(input)
}

fn main() {
    macro_rules! keep {
        ($($item:ty),* $(,)?) => {$(black_box(decode::<$item> as *const ());)*}
    }
    keep!(
        SmallMap<String, String>, BTreeMap<u64, u64>,
        [u64; 2], [u64; 3], [u64; 4], [u8; 32], (u64, u64, u64),
        u8, u32, u64, usize, i8, i32, i64, f64, bool, String, (),
    );
}
