use std::sync::atomic::AtomicPtr;
pub struct BytesVtable {
    pub clone: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Bytes,
    pub to_vec: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub to_mut: unsafe fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub is_unique: unsafe fn(&AtomicPtr<()>) -> bool,
    pub drop: unsafe fn(&mut AtomicPtr<()>, *const u8, usize),
}
pub struct Bytes { pub vtable: &'static BytesVtable, pub ptr: *const u8, pub len: usize, pub data: AtomicPtr<()> }
impl Drop for Bytes {
    #[inline]
    fn drop(&mut self) { unsafe { (self.vtable.drop)(&mut self.data, self.ptr, self.len) } }
}
pub enum Out { Ok(u64, Bytes), Err([u64; 5]) }
