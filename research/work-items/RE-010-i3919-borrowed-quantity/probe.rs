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
use serde::Serialize;
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OrderStatus {
    #[serde(rename_all = "camelCase")]
    Filled {
        total_sz: Quantity,
        avg_px: Quantity,
        oid: u64,
    },
    Resting {
        oid: u64,
    },
    Error(String),
}
extern "Rust" {
    fn format_amount(x: f64) -> String;
}
pub struct Quantity(f64);
impl Serialize for Quantity {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&unsafe { format_amount(self.0) })
    }
}
type Named<'a> = &'a mut rmp_serde::Serializer<
    &'a mut Vec<u8>,
    rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
>;
type Owned<'a> = &'a mut rmp_serde::Serializer<Vec<u8>>;
#[no_mangle]
pub fn retain() {
    std::hint::black_box(OrderStatus::serialize::<Named> as *const ());
    std::hint::black_box(OrderStatus::serialize::<Owned> as *const ());
}
