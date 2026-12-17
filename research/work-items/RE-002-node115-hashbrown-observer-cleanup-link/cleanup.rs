use std::hint::black_box;
use std::ptr::drop_in_place;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(drop_in_place::<guardenv::Observer> as *const ());
    #[cfg(direct)]
    black_box(drop_in_place::<node115_base::daily_liner::DailyLiner> as *const ());
}
