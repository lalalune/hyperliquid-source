#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
// Explicit callback projection, not a substitute claimed equivalent to #115's resolver.
#[inline(never)]
#[no_mangle]
pub fn merge_projection(a: f64, b: f64, c: f64, name: String, other: String, resolver: fn() -> String)
    -> node115_assets::name_amount::NamedAmounts {
    node115_assets::name_amount::merge_named_amounts(a, b, c, name, other, resolver)
}
fn main() { std::hint::black_box(merge_projection as fn(_, _, _, _, _, _) -> _); }
