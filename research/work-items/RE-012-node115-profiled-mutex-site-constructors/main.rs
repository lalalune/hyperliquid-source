//! RE-012-node115-ip-semaphore-constructor main with two ProfiledMutex<T>::new instances (node 115
//! 0x5ab20d0 and 0x5ab1ce0). Value50 and Value50b are 0x50-byte stand-ins for the node values:
//! the first is dropped by its own Drop impl, the second by out-of-line drop glue.
#[path = "../net-utils/src/ip_semaphore.rs"]
pub mod ip_semaphore;

pub use observer_layout as observer;

use ip_semaphore::{IpSemaphore, LockSite};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Value50(pub [u64; 10]);
impl Drop for Value50 {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box((|_: &mut Value50| {}) as fn(&mut Value50))(self)
    }
}
#[inline(never)]
pub fn make50(v: Value50) -> ip_semaphore::ProfiledMutex<Value50> {
    ip_semaphore::ProfiledMutex::new(v)
}
#[inline(never)]
pub fn make50b(v: Value50) -> ip_semaphore::ProfiledMutex<Value50> {
    ip_semaphore::ProfiledMutex::new(v)
}

pub struct Value50b {
    pub digests: Vec<String>,
    pub map: std::collections::BTreeMap<String, Vec<u64>>,
    pub nested: Vec<Vec<String>>,
    pub rest: u64,
}
#[inline(never)]
pub fn make50c(v: Value50b) -> ip_semaphore::ProfiledMutex<Value50b> {
    ip_semaphore::ProfiledMutex::new(v)
}
#[inline(never)]
pub fn make50d(v: Value50b) -> ip_semaphore::ProfiledMutex<Value50b> {
    ip_semaphore::ProfiledMutex::new(v)
}

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Value50b> as unsafe fn(*mut Value50b));
    std::hint::black_box(make50c as fn(Value50b) -> ip_semaphore::ProfiledMutex<Value50b>);
    std::hint::black_box(make50d as fn(Value50b) -> ip_semaphore::ProfiledMutex<Value50b>);
    std::hint::black_box(make50 as fn(Value50) -> ip_semaphore::ProfiledMutex<Value50>);
    std::hint::black_box(make50b as fn(Value50) -> ip_semaphore::ProfiledMutex<Value50>);
    std::hint::black_box(ip_semaphore::Pool::try_acquire_owned as *const ());
    std::hint::black_box(IpSemaphore::new as fn(&str, usize, usize) -> IpSemaphore);
    std::hint::black_box(ip_semaphore::Pool::new as fn(usize, usize, &str) -> ip_semaphore::Pool);
    std::hint::black_box(LockSite::run as *const ());
    std::hint::black_box(ip_semaphore::sample_one_in as *const ());
}
