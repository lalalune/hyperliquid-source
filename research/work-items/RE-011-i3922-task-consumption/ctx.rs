use std::cell::Cell;
#[repr(C)]
struct Context([u64; 6], Cell<u64>, [u64; 2]);
impl Drop for Context {
    fn drop(&mut self) {
        std::hint::black_box(self);
    }
}
thread_local! {
 static LOCAL: Context = const { Context([0;6],Cell::new(0),[0;2]) };
}
pub struct Guard(u64);
impl Guard {
    #[inline(always)]
    pub fn new(id: u64) -> Self {
        Self(LOCAL.try_with(|c| c.1.replace(id)).unwrap_or(0))
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = LOCAL.try_with(|c| c.1.set(self.0));
    }
}
