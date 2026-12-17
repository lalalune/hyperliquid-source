use std::hint::black_box as bb; #[global_allocator] static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use jsonrpsee_types::Id;
fn main() {
    let n = bb(std::env::args().count());
    let a = hl_jritoa_probe::resp_u64(Id::Number(n as u64), n as u64, bb(1 << 20));
    let b = hl_jritoa_probe::resp_str(Id::Number(1), "x".repeat(n), bb(1 << 20));
    let c = hl_jritoa_probe::resp_vec(Id::Number(2), vec!["y".into(); n], bb(1 << 20));
    let d = hl_jritoa_probe::resp_json(Id::Number(3), serde_json::json!({"k": n}), bb(1 << 20));
    println!("{} {} {} {}", a.to_json().get().len(), b.to_json().get().len(), c.to_json().get().len(), d.to_json().get().len());
    let mut x = Vec::new(); hl_jritoa_probe::grow64(&mut x, bb(3)); let mut y = Vec::new(); hl_jritoa_probe::grow24(&mut y, bb(3)); println!("{} {}", x.capacity(), y.capacity());
}
