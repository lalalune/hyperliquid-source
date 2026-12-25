mod connections;
mod profiled_mutex;
use profiled_mutex::ProfiledMutex;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let f = connections::delay_schedule;
    std::hint::black_box(f as *const ());
    let p: &ProfiledMutex<connections::Peers> = unsafe { &*std::hint::black_box(std::ptr::null()) };
    std::hint::black_box(connections::peers_snapshot(p));
    let w: &ProfiledMutex<connections::Words> = unsafe { &*std::hint::black_box(std::ptr::null()) };
    std::hint::black_box(connections::word_snapshot(w));
    let l: &ProfiledMutex<connections::Schedule> = unsafe { &*std::hint::black_box(std::ptr::null()) };
    std::hint::black_box(connections::delay_schedule(l, std::hint::black_box(&true)));
}
