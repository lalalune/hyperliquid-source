//! Compile-only probe for the erased reporter owner.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub fn release_task(task: Box<dyn std::future::Future<Output = ()> + Send>) {
    drop(task)
}
