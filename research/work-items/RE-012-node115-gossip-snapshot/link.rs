#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub static BUILDER: fn(&mut Option<state::Reply>, &Option<state::Cached>) = state::load;
