#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let f: fn(&i3912_set_record::SetRecord) -> i3912_set_record::SetRecord = std::hint::black_box(i3912_set_record::clone_record);
    let r = i3912_set_record::SetRecord { x: 1, set: Default::default() };
    std::hint::black_box(f(&r));
}
