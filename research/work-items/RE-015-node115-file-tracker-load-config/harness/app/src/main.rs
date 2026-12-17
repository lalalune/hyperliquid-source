#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let path = std::hint::black_box(String::from("ip_config.json"));
    let _ = std::hint::black_box(base::file_mod_time_tracker::load_ip_config(path, std::hint::black_box(5)));
}
