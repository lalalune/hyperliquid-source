mod jem;
#[global_allocator]
static ALLOCATOR: jem::Jemalloc = jem::Jemalloc;
use std::hint::black_box;
fn main() {
    black_box(cons::rounds::retain as *const ());
    black_box((cons::users::find as *const (), cons::users::copy as *const (), cons::users::remove as *const ()));
    black_box((cons::users::take as *const (), cons::users::each as *const (), cons::users::observe as *const ()));
}
