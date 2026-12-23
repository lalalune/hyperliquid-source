use std::cell::RefCell;

thread_local! {
    static LOCK_STACK: RefCell<Vec<[u64; 7]>> = const { RefCell::new(Vec::new()) };
}

#[unsafe(no_mangle)]
pub extern "C" fn touch_lock_stack() -> usize {
    LOCK_STACK.with(|v| v.borrow().len())
}
