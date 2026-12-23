#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as bb;
fn main() { let (a, mut r) = hl_tk_probe::ub(); a.send(String::from("x")).unwrap(); bb(r.try_recv().ok()); drop(bb(a)); drop(bb(r)); let (c, mut d) = hl_tk_probe::b(bb(4)); c.try_send(String::from("y")).unwrap(); bb(d.try_recv().ok()); drop(bb(c)); drop(bb(d)); }
