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
use std::collections::{BTreeMap, VecDeque};
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
type Address = [u8; 20];
type Time = [u32; 3];
pub enum NoVoter {}
pub enum Quorum {
    Q,
    N,
}
pub struct Votes {
    pub vks: L1Map<Address, Time>,
    pub hvs: L1Map<NoVoter, Time>,
}
pub struct State {
    pub qst: Quorum,
    pub vts: L1Map<(), Votes>,
}
type Map = L1Map<Address, State>;
#[no_mangle]
pub fn reset(m: &mut Map) {
    *m = L1Map::Small(VecDeque::new());
}
#[no_mangle]
pub static DROP_TREE: unsafe fn(*mut BTreeMap<Address, State>) =
    std::ptr::drop_in_place::<BTreeMap<Address, State>>;
