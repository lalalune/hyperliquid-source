#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[path="../../../../src/node115-db/src/db_home/retention.rs"]
mod retention;
#[unsafe(no_mangle)]
pub fn tail(v: Vec<node115_checkpoint_discovery::Candidate>, n: usize) -> Vec<std::path::PathBuf> {
    retention::checkpoint_removal_paths(v,n)
}
fn main(){}
