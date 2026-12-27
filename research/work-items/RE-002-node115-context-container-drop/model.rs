pub type Shared = std::sync::Arc<[u64; 256]>;
pub type Handle = std::rc::Rc<std::cell::RefCell<Vec<u8>>>;
#[inline(never)]
pub fn arc(x: Shared) {
    drop(x)
}
#[inline(never)]
pub fn rc(x: Handle) {
    drop(x)
}

#[cfg(allocator_probe)]
include!("alloc.rs");
