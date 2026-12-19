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
use serde::{ser::SerializeStruct, Serialize, Serializer};
#[derive(Serialize)]
struct Row {
    a: u64,
    b: u64,
    c: u64,
}
struct List(Vec<Row>);
#[inline(never)]
fn values<S: Serializer>(s: S, list: &List) -> Result<S::Ok, S::Error> {
    list.0.serialize(s)
}
impl Serialize for List {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        values(s, self)
    }
}
struct Data(List);
#[inline(never)]
fn field<T: SerializeStruct>(obj: &mut T, v: &List) -> Result<(), T::Error> {
    obj.serialize_field("spot_dusting_opted_out_users", v)
}
#[inline(never)]
fn other<T: SerializeStruct>(obj: &mut T, v: &List) -> Result<(), T::Error> {
    obj.serialize_field("non_circulating_users", v)
}
impl Serialize for Data {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut obj = s.serialize_struct("Data", 2)?;
        field(&mut obj, &self.0)?;
        other(&mut obj, &self.0)?;
        obj.end()
    }
}
fn main() {
    let v = std::hint::black_box(Data(List(Vec::new())));
    let _ = std::hint::black_box(serde_json::to_vec_pretty(&v));
}
