#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let e: errs::ErrorCode = unsafe { std::mem::transmute(std::hint::black_box(7u16)) };
    let _ = std::hint::black_box(msgs::describe(&e, std::hint::black_box(true)));
}
