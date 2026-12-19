#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            std::hint::assert_unchecked(l.size() != 0);
            if l.align() <= 16 && l.align() <= l.size() {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32)
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.align() <= l.size() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
    }
    #[global_allocator]
    static A: SizedAlloc = SizedAlloc;
}
use serde::{Serialize, Serializer};
pub struct Timestamp([u32; 3]);
struct DisplayTime<'a>(&'a Timestamp);
impl std::fmt::Display for DisplayTime<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {} {}", self.0 .0[0], self.0 .0[1], self.0 .0[2])
    }
}
impl Serialize for Timestamp {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let d = DisplayTime(self);
        s.collect_str(&&d)
    }
}
pub struct Outer {
    data: Timestamp,
    nonce: u64,
}
use serde::ser::SerializeStruct;
#[inline(never)]
fn time_field<S: SerializeStruct>(s: &mut S, x: &Timestamp) -> Result<(), S::Error> {
    s.serialize_field("wall_clock_time", x)
}
impl Serialize for Outer {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut obj = s.serialize_struct("Outer", 2)?;
        time_field(&mut obj, &self.data)?;
        obj.serialize_field("nonce", &self.nonce)?;
        obj.end()
    }
}
#[no_mangle]
pub fn encode(value: &Outer) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(value)
}
#[no_mangle]
pub fn compact(value: &Outer) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(value)
}
pub struct Control {
    data: Timestamp,
    nonce: u64,
}
#[inline(never)]
fn control_time_field<S: SerializeStruct>(s: &mut S, x: &Timestamp) -> Result<(), S::Error> {
    s.serialize_field("wall_clock_tim", x)
}
impl Serialize for Control {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut obj = s.serialize_struct("Control", 2)?;
        control_time_field(&mut obj, &self.data)?;
        obj.serialize_field("nonce", &self.nonce)?;
        obj.end()
    }
}
#[no_mangle]
pub fn other_encode(value: &Control) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(value)
}
#[no_mangle]
pub fn other_compact(value: &Control) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(value)
}
