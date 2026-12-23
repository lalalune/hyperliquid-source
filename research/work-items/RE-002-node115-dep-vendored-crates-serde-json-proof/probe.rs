use serde_json::Error;
use std::ptr::drop_in_place;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let _ = std::hint::black_box(serde_json::from_slice::<serde_json::Value>(std::hint::black_box(b"[]")));
    macro_rules! retain {
        ($($t:ty),+) => {$(
            std::hint::black_box(drop_in_place::<Result<Vec<$t>, Error>> as unsafe fn(*mut _));
        )+};
    }
    retain!(i64, [u8; 32], [u64; 5], String, (String, u64), (String, [u64; 3]), (String, [u64; 5]));
}
