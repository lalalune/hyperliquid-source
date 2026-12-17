#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let cfg = &*global_constants::STATIC_CONFIG;
    println!("{} {} {} {}", cfg.home_dir, cfg.cham_dir, cfg.code_dir, cfg.aws_name);
    let _ = std::hint::black_box(global_constants::aws_name_path());
    let _ = std::hint::black_box(global_constants::read_aws_name_fallback());
    let _ = std::hint::black_box(global_constants::home_dir());
    let _ = std::hint::black_box(global_constants::cham_dir("/tmp"));
    let _ = std::hint::black_box(global_constants::read_aws_name("/tmp"));
    let s = std::hint::black_box(String::from("{}"));
    let _ = std::hint::black_box(serde_json::from_str::<serde_json::Value>(&s));
    let _ = std::hint::black_box(std::env::var_os("HOME"));
}
