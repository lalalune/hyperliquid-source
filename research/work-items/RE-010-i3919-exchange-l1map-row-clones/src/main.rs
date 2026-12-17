#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    l1map_rows_ua::run();
    l1map_rows_ua::pad();
    l1map_rows_uc::run();
    l1map_rows_uc::pad();
    l1map_rows_ud::run();
    l1map_rows_ud::pad();
    l1map_rows_ue::run();
    l1map_rows_ue::pad();
    l1map_rows_uf::run();
    l1map_rows_uf::pad();
    l1map_rows_uh::run();
    l1map_rows_uh::pad();
    l1map_rows_uk::run();
    l1map_rows_uk::pad();
    l1map_rows_ul::run();
    l1map_rows_ul::pad();
    l1map_rows_la::run();
    l1map_rows_la::pad();
    l1map_rows_lb::run();
    l1map_rows_lb::pad();
    l1map_rows_ld::run();
    l1map_rows_ld::pad();
}
