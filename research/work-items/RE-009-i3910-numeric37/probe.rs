#![forbid(unsafe_code)]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(anyhow::Error::msg::<String> as fn(_) -> _);
    std::hint::black_box(anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> _);
    std::hint::black_box(std::ptr::drop_in_place::<std::process::Command> as *const ());
}
