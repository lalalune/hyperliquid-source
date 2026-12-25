//! Readers behind the profiled read closures of the info service, node #115.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub mod defaults;
pub mod lock;
pub mod model;
pub mod outcome;
pub mod reads;
pub mod user;
fn main() {
    reads::keep();
    std::hint::black_box((outcome::keep_settled as *const (), user::role as *const (), user::answer as *const (), user::other_tier as *const ()));
    std::hint::black_box((outcome::refuse as *const (), user::refuse as *const ()));
    std::hint::black_box((sampler::outcome::refuse as *const (), user::other_colon_searches as *const (), outcome::hold as *const (), outcome::more as *const (), user::more as *const ()));
    std::hint::black_box((sampler::outcome::more as *const (), sampler::user::more as *const ()));
}
