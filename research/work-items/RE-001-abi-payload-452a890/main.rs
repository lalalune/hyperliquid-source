use std::any::Any;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(payload::message as fn(Box<dyn Any + Send>) -> String);
}
