// SPDX-License-Identifier: MIT
#[global_allocator]
static G: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
  let mut v = Vec::new();
  let n: u64 = std::env::args().count() as u64;
  for i in 0..n { l::push64(&mut v, i); }
  println!("{}", v.len());
}
