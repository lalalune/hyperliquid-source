mod check;
mod jem_shim;
mod users;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    black_box(check::check as *const ());
    black_box(users::text as *const ());
    black_box(users::copies as *const ());
    black_box(users::read as *const ());
    black_box(users::release as *const ());
}
