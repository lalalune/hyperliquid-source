#[global_allocator]
static A: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn main() {
    if std::env::args().len() < 2 {
        return;
    }
    p20_rmp_n0::run();
    p20_rmp_lists::run();
    p20_rmp_maps_flat::run();
    p20_rmp_maps_mixed::run();
    p20_rmp_maps_more::run();
    p20_rmp_maps_plain::run();
    p20_rmp_sets::run();
    p20_rmp_trees::run();
}
