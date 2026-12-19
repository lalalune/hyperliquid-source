//! Model the worker's two adjacent owned paths. Only build and inspect the object.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Temp(String);

impl Drop for Temp {
    fn drop(&mut self) {
        backend::remove(&self.0).ok();
    }
}

pub struct Pending(pub Temp, pub Option<Temp>);

#[no_mangle]
pub fn retain() -> unsafe fn(*mut Pending) {
    std::ptr::drop_in_place::<Pending>
}

#[no_mangle]
pub fn optional() -> unsafe fn(*mut Option<Temp>) {
    std::ptr::drop_in_place::<Option<Temp>>
}
