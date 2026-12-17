#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { let d = std::hint::black_box(chrono::Utc::now().naive_utc()); println!("{}", hl_chrono_fmt_probe::fmt_naive(&d)); let n = std::hint::black_box(3usize); let mut a = Vec::new(); hl_chrono_fmt_probe::grow64(&mut a, n); let mut b = Vec::new(); hl_chrono_fmt_probe::grow24(&mut b, n); println!("{} {}", a.capacity(), b.capacity()); }
