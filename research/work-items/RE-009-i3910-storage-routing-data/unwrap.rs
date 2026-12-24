#[global_allocator]
static ALLOCATOR: jem_shim::JemShim = jem_shim::JemShim;
#[inline(never)]
pub fn checkpoint(result: anyhow::Result<()>) {
    result.unwrap()
}

fn main() {
    checkpoint(std::hint::black_box(Ok(())))
}
