//! Only links the two entry points into a ThinLTO binary. Never run.
extern crate jem_shim;
#[global_allocator]
static A: jem_shim::JemShim = jem_shim::JemShim;
fn main() {
    let f = std::hint::black_box([archive::scan as *const () as usize, archive::point as *const () as usize]);
    std::process::exit((f[0] ^ f[1]) as i32);
}
