//! Links the two row writes. Compiled and compared only, never run.
mod jem_shim;
#[global_allocator]
static A: jem_shim::JemShim = jem_shim::JemShim;
fn main() {
    let f = std::hint::black_box([
        row::put_height as *const () as usize, row::put_place as *const () as usize, row::more as *const () as usize,
        row::more_place as *const () as usize, row::join as *const () as usize, row::io_a as *const () as usize,
        row::io_b as *const () as usize, row::put_block as *const () as usize, row::more_block as *const () as usize,
        row::archive::drop_block as *const () as usize,
    ]);
    std::process::exit(f.iter().fold(0, |a, b| a ^ b) as i32);
}
