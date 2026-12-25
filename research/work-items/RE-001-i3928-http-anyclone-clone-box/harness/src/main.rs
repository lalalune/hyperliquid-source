
#![allow(dead_code)]
pub mod jem {
    use std::alloc::{GlobalAlloc, Layout};
    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
        fn _rjem_realloc(p: *mut u8, size: usize) -> *mut u8;
        fn _rjem_rallocx(p: *mut u8, size: usize, flags: i32) -> *mut u8;
    }
    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
    }
    pub struct Jem;
    unsafe impl GlobalAlloc for Jem {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let f = flags(l.align(), l.size());
            unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
        }
        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { _rjem_sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
        #[inline]
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            let f = flags(l.align(), n);
            unsafe { if f == 0 { _rjem_realloc(p, n) } else { _rjem_rallocx(p, n, f) } }
        }
    }
    #[global_allocator]
    static A: Jem = Jem;
}
use std::any::Any;
use std::net::IpAddr;
pub trait AnyClone: Any {
    fn clone_box(&self) -> Box<dyn AnyClone + Send + Sync>;
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}
impl<T: Clone + Send + Sync + Any> AnyClone for T {
    fn clone_box(&self) -> Box<dyn AnyClone + Send + Sync> { Box::new(self.clone()) }
    fn as_any(&self) -> &dyn Any { self }
    fn as_any_mut(&mut self) -> &mut dyn Any { self }
    fn into_any(self: Box<Self>) -> Box<dyn Any> { self }
}
pub fn mk(x: IpAddr) -> Box<dyn AnyClone + Send + Sync> { Box::new(x) }
fn main() {
    let ip: IpAddr = std::env::args().count().to_string().parse().unwrap_or(IpAddr::from([0u8; 4]));
    let b = mk(ip);
    let c = b.clone_box();
    std::hint::black_box(c.as_any().downcast_ref::<IpAddr>().is_some());
    std::hint::black_box(c.into_any());
}
