#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn render(args: std::fmt::Arguments<'_>) -> String { std::fmt::format(args) }

#[no_mangle]
pub fn single(x: &dyn std::fmt::Display) -> String {
    render(format_args!("{}", x))
}
