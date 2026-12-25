//! Links the harness so that ThinLTO runs. Never executed.
#[global_allocator]
static GLOBAL: jem_shim::JemShim = jem_shim::JemShim;

fn main() {
    commit::keep();
}
