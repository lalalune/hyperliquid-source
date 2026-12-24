#[global_allocator]
static GLOBAL: jem_shim::JemShim = jem_shim::JemShim;

// Links the harness so that ThinLTO runs. Never executed.
fn main() {
    let f: fn(names::Input, [u32; 3]) -> Result<names::Annotation, names::Error> = names::validate;
    std::hint::black_box(f);
    std::hint::black_box(names::discard as fn(_));
    std::hint::black_box(names::discard_more as fn(_));
    std::hint::black_box(names::discard_vec as fn(_));
    std::hint::black_box(names::omit as fn(_));
}
