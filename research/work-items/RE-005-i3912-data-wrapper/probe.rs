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
pub struct Bytes {
    bytes: Vec<u8>,
    shared: usize,
}
#[inline(never)]
fn as_text(b: &[u8]) -> String {
    {
        use std::fmt::Write;
        let mut s = String::from("0x");
        for x in b {
            write!(s, "{x:02x}").unwrap();
        }
        s
    }
}
impl Serialize for Bytes {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&as_text(&self.bytes))
        } else {
            s.serialize_bytes(&self.bytes)
        }
    }
}
pub struct Unvalidated(Bytes);
impl Serialize for Unvalidated {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Unvalidated", &self.0)
    }
}
pub struct Outer {
    data: Unvalidated,
    nonce: u64,
}
use serde::ser::SerializeStruct;
#[inline(never)]
fn data_field<S: SerializeStruct>(s: &mut S, x: &Unvalidated) -> Result<(), S::Error> {
    s.serialize_field("data", x)
}
impl Serialize for Outer {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut obj = s.serialize_struct("Outer", 2)?;
        data_field(&mut obj, &self.data)?;
        obj.serialize_field("nonce", &self.nonce)?;
        obj.end()
    }
}
pub struct Named(&'static str, Bytes);
impl Serialize for Named {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct(self.0, &self.1)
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
#[no_mangle]
pub fn secondary(value: &Named) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(value)
}
