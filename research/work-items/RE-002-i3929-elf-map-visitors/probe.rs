use small_map::SmallMap;
use std::hint::black_box;

#[inline(never)]
fn parse<'a, T: serde::Deserialize<'a>>(input: &'a [u8]) -> Result<T, rmp_serde::decode::Error> {
    rmp_serde::from_slice(input)
}

fn main() {
    macro_rules! retain {
        ($($ty:ty),*) => {$(black_box(parse::<$ty> as *const ());)*}
    }
    retain!(SmallMap<u64,u64>,SmallMap<String,String>,SmallMap<u32,u32>,SmallMap<u64,[u64;4]>,
        (u64,u64),(u32,u32),(String,u64),([u8;20],u64),(u64,Vec<u8>),Vec<u64>);
}
