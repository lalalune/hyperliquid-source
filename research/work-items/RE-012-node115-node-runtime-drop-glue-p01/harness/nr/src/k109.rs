use crate::*;
#[repr(C)]
pub struct Vt { x: [usize; 4], drop: unsafe fn(&mut *mut (), *const u8, usize) }
#[repr(C)]
pub struct By { vt: &'static Vt, p: *const u8, l: usize, d: *mut () }
impl Drop for By { #[inline] fn drop(&mut self) { unsafe { (self.vt.drop)(&mut self.d, self.p, self.l) } } }
#[repr(C)]
pub struct K109 { x: [u64; 4], a: String, b: String, c: String, d: [u64; 3], e: Option<By> }
pins!(K109);
