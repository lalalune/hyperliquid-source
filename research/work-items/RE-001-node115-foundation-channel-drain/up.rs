//! Compile-only ownership witness. The indirect call allows unwinding at
//! row +16. It does not identify the original payload or callback ABI.
use std::sync::Arc;
#[repr(C)]
pub struct Value<T>(fn(&mut T), T);
impl<T> Drop for Value<T> {
    #[inline(never)]
    fn drop(&mut self) {
        (self.0)(&mut self.1)
    }
}
#[repr(C)]
pub struct Row([u64; 2], Value<[u64; 42]>);
#[repr(C)]
pub struct Bundle(Vec<Row>, [u64; 4]);
#[repr(C)]
pub struct Item([u64; 4], Arc<Bundle>);
#[repr(C)]
pub struct Message(Vec<Item>, [u64; 8]);
const _: [(); 88] = [(); std::mem::size_of::<Message>()];
#[inline(never)]
pub fn release(m: Arc<Bundle>) {
    drop(m)
}

const _: () = {
    assert!(std::mem::size_of::<Item>() == 40);
    assert!(std::mem::size_of::<Row>() == 360);
    assert!(std::mem::size_of::<Bundle>() == 56);
};
