use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Row([u64; 2], String, [u64; 10], Option<String>, [u64; 3]);

#[allow(dead_code)]
enum Rows {
    Values(Vec<Row>),
    Empty,
    Other,
}

fn main() {
    black_box(std::ptr::drop_in_place::<Rows> as unsafe fn(*mut Rows));
}
