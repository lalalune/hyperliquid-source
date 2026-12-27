#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: jem::Jem = jem::Jem;
fn main() { hl_bole_l1::settle::anchor(); hl_bole_l1::lookup::anchor(); }
