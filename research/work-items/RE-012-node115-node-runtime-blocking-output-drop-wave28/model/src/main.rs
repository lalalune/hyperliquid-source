#![allow(dead_code)]
use std::hint::black_box;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Opaque stand-in for the base read_from_file instance (0x50dc740).
#[inline(never)]
fn read_from_file(path: &str) -> anyhow::Result<Vec<[u8; 20]>> {
    black_box(path);
    black_box(Ok(Vec::new()))
}

pub fn spawn(path: String) -> tokio::task::JoinHandle<anyhow::Result<Vec<[u8; 20]>>> {
    tokio::task::spawn_blocking(move || read_from_file(&path))
}

fn main() {
    black_box(spawn as fn(_) -> _);
}
