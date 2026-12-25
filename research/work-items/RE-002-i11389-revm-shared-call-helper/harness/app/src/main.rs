#![forbid(unsafe_code)]
#![allow(unused_imports, unused_mut, dead_code)]
use core::hint::black_box;
use opcode_hosts::{Db, E1, E2, E3};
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
    black_box(opcode_cb::grow as *const ());
    #[cfg(feature = "cb-tab0")]
    { r += opcode_cb::h1(n) as i32; }
    #[cfg(feature = "cb-commit0")]
    { r += opcode_cb::commit_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "cb-plain0")]
    { r += opcode_cb::plain_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "cb-inspect0")]
    { r += opcode_cb::inspect_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "cb-tab1")]
    { r += opcode_cb::h2(n) as i32; }
    #[cfg(feature = "cb-commit1")]
    { r += opcode_cb::commit_h2(db::<E2>(), buf) as i32; }
    #[cfg(feature = "cb-plain1")]
    { r += opcode_cb::plain_h2(db::<E2>(), buf) as i32; }
    #[cfg(feature = "cb-inspect1")]
    { r += opcode_cb::inspect_h2(db::<E2>(), buf) as i32; }
    #[cfg(feature = "cd-tab0")]
    { r += opcode_cd::h1(n) as i32; }
    #[cfg(feature = "cd-commit0")]
    { r += opcode_cd::commit_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "cd-plain0")]
    { r += opcode_cd::plain_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "cd-inspect0")]
    { r += opcode_cd::inspect_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "ce-tab0")]
    { r += opcode_ce::h3(n) as i32; }
    #[cfg(feature = "ce-commit0")]
    { r += opcode_ce::commit_h3(db::<E3>(), buf) as i32; }
    #[cfg(feature = "ce-plain0")]
    { r += opcode_ce::plain_h3(db::<E3>(), buf) as i32; }
    #[cfg(feature = "ce-inspect0")]
    { r += opcode_ce::inspect_h3(db::<E3>(), buf) as i32; }
    #[cfg(feature = "ca-tab0")]
    { r += opcode_ca::h1(n) as i32; }
    #[cfg(feature = "ca-commit0")]
    { r += opcode_ca::commit_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "ca-plain0")]
    { r += opcode_ca::plain_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "ca-inspect0")]
    { r += opcode_ca::inspect_h1(db::<E1>(), buf) as i32; }
    #[cfg(feature = "ca-tab1")]
    { r += opcode_ca::h3(n) as i32; }
    #[cfg(feature = "ca-commit1")]
    { r += opcode_ca::commit_h3(db::<E3>(), buf) as i32; }
    #[cfg(feature = "ca-plain1")]
    { r += opcode_ca::plain_h3(db::<E3>(), buf) as i32; }
    #[cfg(feature = "ca-inspect1")]
    { r += opcode_ca::inspect_h3(db::<E3>(), buf) as i32; }
    std::process::exit(r);
}
