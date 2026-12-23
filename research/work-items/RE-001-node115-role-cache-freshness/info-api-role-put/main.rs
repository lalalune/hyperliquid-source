use hl_w21_ihb_lib_hb16::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let mut cache = Cache::unbounded();
    for i in 0..black_box(128) {
        let key = Address([i; 20]);
        black_box(put(
            &mut cache,
            key,
            black_box(Record {
                count: 1,
                clock: [0; 3],
                tag: Tag::A,
                payload: [0; 20],
            }),
        ));
        black_box(peek(&cache, &key));
    }
}
