#![forbid(unsafe_code)]
#![allow(unused_imports, unused_mut, dead_code)]
use core::hint::black_box;
use opcode_hosts::{Db, E1, E3};
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn db<E>() -> Db<E> {
    Box::leak(Box::default())
}

fn main() {
    let arg = std::env::args().last().unwrap_or_default();
    let (n, buf) = (arg.len(), arg.as_bytes());
    let mut r = 0;
    black_box(opcode_base::grow as *const ());
    #[cfg(feature = "cd-tab0")]
    { r += opcode_cd::h1(n) as i32; }
    #[cfg(feature = "cd-mark0")]
    { r += opcode_cd::mark_h1(n) as i32; }
    #[cfg(feature = "cd-commit0")]
    { r += opcode_cd::commit_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "cd-plain0")]
    { r += opcode_cd::plain_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "cd-inspect0")]
    { r += opcode_cd::inspect_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "ca-tab0")]
    { r += opcode_ca::h1(n) as i32; }
    #[cfg(feature = "ca-mark0")]
    { r += opcode_ca::mark_h1(n) as i32; }
    #[cfg(feature = "ca-commit0")]
    { r += opcode_ca::commit_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "ca-plain0")]
    { r += opcode_ca::plain_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "ca-inspect0")]
    { r += opcode_ca::inspect_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "ca-tab1")]
    { r += opcode_ca::h3(n) as i32; }
    #[cfg(feature = "ca-mark1")]
    { r += opcode_ca::mark_h3(n) as i32; }
    #[cfg(feature = "ca-commit1")]
    { r += opcode_ca::commit_h3(db::<E3>(), buf) as i32; }
    #[cfg(feature = "ca-plain1")]
    { r += opcode_ca::plain_h3(db::<E3>(), buf) as i32; }
    #[cfg(feature = "ca-inspect1")]
    { r += opcode_ca::inspect_h3(db::<E3>(), buf) as i32; }
    std::process::exit(r);
}
