#![forbid(unsafe_code)]
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn keep_vt(e: hyper::Error, i: std::io::Error) -> [Box<dyn std::error::Error + Send + Sync>; 2] { [Box::new(e), Box::new(i)] }
fn main() {
    std::hint::black_box(keep_vt as fn(_, _) -> _);
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 99 { return; }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(hl_i3929_hhw2_lib16::exercise_all(&args[1], &args[2]));
}
