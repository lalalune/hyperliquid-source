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
struct Extra(Vec<u8>);
#[inline(never)]
fn send<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
    let text = String::from_utf8_lossy(v);
    s.serialize_str(&text)
}
impl Serialize for Extra {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        send(&self.0, s)
    }
}
#[derive(Serialize)]
struct Message<'a> {
    token: String,
    amount: String,
    #[serde(rename = "extraData")]
    data: &'a Extra,
    nonce: u64,
}
fn pretty(m: &Message) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(m)
}
fn main() {
    fn grow(dest: &mut Vec<u64>, more: &[u64]) {
        dest.extend_from_slice(more)
    }
    std::hint::black_box(grow as fn(&mut _, &_));
    std::hint::black_box(
        send::<&mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>>
            as *const (),
    );
    std::hint::black_box(pretty as fn(&_) -> _);
}
