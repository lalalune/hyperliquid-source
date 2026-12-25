#![forbid(unsafe_code)]
use node115_base::{build_mode::cached_arguments, registration::Registration};
use node115_db::{
    db_home::publish::discard_wrapped,
    owned_db_home::{OwnedDbDir, acquire_core_directories},
};
use std::{hint::black_box, ptr::drop_in_place, sync::Arc};

#[cfg(feature = "jemalloc")]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Retain real callers of both the directory and base accesses.
    black_box(cached_arguments as *const ());
    black_box(OwnedDbDir::initialize_build_mode as *const ());
    black_box(discard_wrapped as *const ());
    black_box(acquire_core_directories as *const ());
    black_box(OwnedDbDir::new as *const ());
    black_box(drop_in_place::<Arc<OwnedDbDir>> as *const ());
    black_box(Registration::strict as *const ());
    black_box(drop_in_place::<Registration> as *const ());
}
