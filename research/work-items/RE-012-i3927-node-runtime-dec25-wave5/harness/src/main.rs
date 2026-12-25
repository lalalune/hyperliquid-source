mod jem_shim;
#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;
fn main() {
    keep();
}
mod file_mod_time_tracker;
mod profiled;
mod startup;

fn keep() {
    std::hint::black_box((startup::validator_wallet as *const (), wallet::other_error as *const ()));
    std::hint::black_box(wallet::wallet_from_key as *const ());
}
