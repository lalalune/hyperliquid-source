//! Keeps the readers of the library crate reachable. The program is never run.
#[global_allocator]
static GLOBAL: j::Jemalloc = j::Jemalloc;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() > 1 { rd::exercise_all(a[1].as_bytes()); }
}
