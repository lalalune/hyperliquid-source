use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(i890_dex::hand_over as fn(&mut i890_dex::St, i890_dex::Addr, u64, i890_dex::Side, i890_dex::Big, i890_dex::Mode));
    black_box(i890_dex::collect_map as fn(std::collections::BTreeMap<u64, [u64; 4]>) -> Vec<(u64, [u64; 4])>);
    black_box(i890_dex::Ctx::<'static>::f as fn(&mut i890_dex::Ctx<'static>, u64, Option<u64>) -> Result<(), i890_dex::Code>);
}
