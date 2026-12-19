#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            _rjem_mallocx(
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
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
use node115_alt_trading_action_serialize::types::Tif;
use serde::ser::SerializeStruct;
type Encoder = rmp_serde::Serializer<Vec<u8>>;
type Fields<'a> = <&'a mut Encoder as serde::Serializer>::SerializeStruct;
#[inline(never)]
fn time_field(
    fields: &mut Fields<'_>,
    value: &Option<Tif>,
) -> Result<(), rmp_serde::encode::Error> {
    fields.serialize_field("t", value)
}
#[no_mangle]
pub fn reserve_words(words: &mut Vec<u64>, additional: usize) {
    words.reserve(additional)
}

#[no_mangle]
pub fn record(s: &mut Encoder, value: &Option<Tif>) -> Result<(), rmp_serde::encode::Error> {
    use serde::Serializer;
    let mut obj = s.serialize_struct("Order", 1)?;
    time_field(&mut obj, value)?;
    obj.end()
}
