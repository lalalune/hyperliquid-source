mod gossip_config;
mod limited_display;
mod file_tracker;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
fn eat1(e: ext::NodeError) { std::hint::black_box(&e); }
#[inline(never)]
fn eat2(e: ext::NodeError) { std::hint::black_box(&e); }
#[inline(never)]
fn eat3(e: ext::NodeError) { std::hint::black_box(&e); }
fn main() {
    let t = std::hint::black_box(file_tracker::new as fn(ext::FileSpec, &ext::Chain) -> ext::Tracker);
    std::hint::black_box(t(ext::FileSpec { path: String::new(), required: true }, &ext::Chain::Testnet));
    std::hint::black_box(file_tracker::new(ext::FileSpec { path: String::from("b"), required: std::hint::black_box(false) }, &ext::Chain::Local));
    for _ in 0..std::hint::black_box(3) { std::hint::black_box(chrono::Utc::now()); }
    std::hint::black_box(chrono::Utc::now().timestamp());
    std::hint::black_box(chrono::Utc::now().naive_utc());
    let c: ext::Chain = std::hint::black_box(ext::Chain::Mainnet);
    let f = std::hint::black_box(gossip_config::load_or_default as fn(ext::Chain) -> _);
    std::hint::black_box(f(c));
    for (i, g) in [eat1 as fn(_), eat2, eat3].into_iter().enumerate() { std::hint::black_box(g)(ext::make_err(i as u64)); }
}
