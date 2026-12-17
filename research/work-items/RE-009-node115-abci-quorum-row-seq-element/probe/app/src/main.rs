#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use serde::Serialize;

#[derive(Serialize)]
pub struct Row0 { pub h: [u8; 24], pub a: Vec<u32>, pub b: (String, String) }
#[derive(Serialize)]
pub struct Row1 { pub h: [u8; 24], pub a: Vec<u32>, pub b: (String, String) }
#[derive(Serialize)]
pub struct Wrap { pub r0: Vec<(u64, Row0)>, pub r1: Vec<(u64, Row1)> }

fn main() {
    let w = std::hint::black_box(Wrap { r0: Vec::new(), r1: Vec::new() });
    println!("{}", rmp_serde::to_vec_named(&w).unwrap().len());
    println!("{}", rmp_serde::to_vec(&w).unwrap().len());
}
