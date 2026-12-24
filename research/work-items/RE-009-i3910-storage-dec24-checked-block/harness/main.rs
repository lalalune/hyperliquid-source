//! Keeps the conversion reachable. Never run.
#[global_allocator]
static GLOBAL: jem_shim::JemShim = jem_shim::JemShim;

fn main() {
    let p = std::hint::black_box(std::ptr::null::<block::Wire>());
    if !p.is_null() {
        let r = check::convert(unsafe { std::ptr::read(p) });
        std::process::exit(match std::hint::black_box(r) {
            Ok(b) => check::other_roots(&b.body, std::env::args().count()).0[0] as i32,
            Err(e) => e.0 as i32,
        });
    }
}
