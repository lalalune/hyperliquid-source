//! Only links the entry points into a ThinLTO binary. Never run.
extern crate jem_shim;
#[global_allocator]
static A: jem_shim::JemShim = jem_shim::JemShim;
fn main() {
    let f = std::hint::black_box(crit::crit_msg::configure as *const () as usize);
    #[cfg(not(neg_no_vtable))]
    std::hint::black_box(crit::lazy_mutex::boxed as *const ());
    std::process::exit(f as i32);
}
