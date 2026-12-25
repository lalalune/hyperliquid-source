//! Links the probes. Compiled and compared only, never run.
extern crate jem_shim;
mod row;
#[global_allocator]
static A: jem_shim::JemShim = jem_shim::JemShim;
fn main() {
    let f = std::hint::black_box([
        row::count_unit as *const () as usize,
        row::count_unit_2 as *const () as usize,
        row::unit_users as *const () as usize,
        row::count_hub as *const () as usize,
        row::count_hub_2 as *const () as usize,
        row::hub_users as *const () as usize,
        row::count_after as *const () as usize,
        row::count_after_2 as *const () as usize,
        row::after_users as *const () as usize,
        row::join as *const () as usize,
    ]);
    std::process::exit(f.iter().fold(0, |a, b| a ^ b) as i32);
}
