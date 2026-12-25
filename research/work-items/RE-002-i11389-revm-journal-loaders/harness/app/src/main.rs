#![forbid(unsafe_code)]
#![allow(unused_imports, unused_mut, dead_code)]
use core::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let arg = std::env::args().last().unwrap_or_default();
    let (n, buf, state) = (arg.len(), arg.as_bytes(), opcode_hosts::state());
    let mut r = 0;
    black_box(opcode_base::grow as *const ());
    #[cfg(feature = "cb-tab0")]
    { r += opcode_cb::h1(n) as i32; }
    #[cfg(feature = "cb-plain0")]
    { r += opcode_cb::plain_h1(state, buf) as i32; }
    #[cfg(feature = "cb-inspect0")]
    { r += opcode_cb::inspect_h1(state, buf) as i32; }
    #[cfg(feature = "cb-many0")]
    { r += opcode_cb::many_h1(state, buf) as i32; }
    #[cfg(feature = "cb-tab1")]
    { r += opcode_cb::h2(n) as i32; }
    #[cfg(feature = "cb-plain1")]
    { r += opcode_cb::plain_h2(state, buf) as i32; }
    #[cfg(feature = "cb-inspect1")]
    { r += opcode_cb::inspect_h2(state, buf) as i32; }
    #[cfg(feature = "cb-many1")]
    { r += opcode_cb::many_h2(state, buf) as i32; }
    #[cfg(feature = "cd-tab0")]
    { r += opcode_cd::h1(n) as i32; }
    #[cfg(feature = "cd-plain0")]
    { r += opcode_cd::plain_h1(state, buf) as i32; }
    #[cfg(feature = "cd-inspect0")]
    { r += opcode_cd::inspect_h1(state, buf) as i32; }
    #[cfg(feature = "cd-many0")]
    { r += opcode_cd::many_h1(state, buf) as i32; }
    #[cfg(feature = "cd-tab1")]
    { r += opcode_cd::h3(n) as i32; }
    #[cfg(feature = "cd-plain1")]
    { r += opcode_cd::plain_h3(state, buf) as i32; }
    #[cfg(feature = "cd-inspect1")]
    { r += opcode_cd::inspect_h3(state, buf) as i32; }
    #[cfg(feature = "cd-many1")]
    { r += opcode_cd::many_h3(state, buf) as i32; }
    #[cfg(feature = "cd-commit1")]
    { r += opcode_cd::commit(state, buf) as i32; }
    #[cfg(feature = "ca-tab0")]
    { r += opcode_ca::h1(n) as i32; }
    #[cfg(feature = "ca-plain0")]
    { r += opcode_ca::plain_h1(state, buf) as i32; }
    #[cfg(feature = "ca-inspect0")]
    { r += opcode_ca::inspect_h1(state, buf) as i32; }
    #[cfg(feature = "ca-many0")]
    { r += opcode_ca::many_h1(state, buf) as i32; }
    #[cfg(feature = "ca-tab1")]
    { r += opcode_ca::h3(n) as i32; }
    #[cfg(feature = "ca-plain1")]
    { r += opcode_ca::plain_h3(state, buf) as i32; }
    #[cfg(feature = "ca-inspect1")]
    { r += opcode_ca::inspect_h3(state, buf) as i32; }
    #[cfg(feature = "ca-many1")]
    { r += opcode_ca::many_h3(state, buf) as i32; }
    #[cfg(feature = "ca-commit1")]
    { r += opcode_ca::commit(state, buf) as i32; }
    std::process::exit(r);
}
