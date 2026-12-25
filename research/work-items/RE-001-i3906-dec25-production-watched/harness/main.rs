//! Only links the entry point into a ThinLTO binary. Never run.
extern crate jem_shim;
#[global_allocator]
static A: jem_shim::JemShim = jem_shim::JemShim;
fn main() {
    let m = std::hint::black_box(watch::monitor());
    std::process::exit(m.watched().len() as i32);
}
