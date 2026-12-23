use std::{cell::RefCell, collections::{HashMap,hash_map::RandomState}};
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

thread_local! {
    pub static VALUES: RefCell<HashMap<String, String>> = RefCell::new(HashMap::new());
}
#[inline(never)]
pub fn set(v: HashMap<String, String>) { VALUES.set(v) }
#[inline(never)]
pub fn key() -> &'static std::thread::LocalKey<RefCell<HashMap<String, String>>> { &VALUES }
#[inline(never)]
pub fn state() -> RandomState { RandomState::new() }
#[inline(never)]
pub fn map() -> HashMap<String,String> { HashMap::new() }
fn main() {
    std::hint::black_box((set as *const (),key as *const (),state as *const (), map as *const ()));
}
