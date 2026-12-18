#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::collections::VecDeque;
#[repr(C)]
// Layout probe only. Flush is an unresolved, potentially unwinding Rust operation.
pub struct Writer(
    String,
    Vec<u8>,
    [u64; 3],
    Option<(String, Vec<String>, u64)>,
    [u64; 6],
);
impl Drop for Writer {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { flush(self) }
    }
}
unsafe extern "Rust" {
    fn flush(w: &mut Writer);
}
#[repr(C)]
pub struct Metrics {
    state: State,
    prefix: [u64; 4],
    name: String,
    ring: VecDeque<u64>,
    buf: Vec<u64>,
    counts: [u64; 4],
    w1: Option<Writer>,
    w2: Option<Writer>,
    extra: [u64; 13],
}
// Declaration order models destruction. Rust selects the physical field order.
pub struct Tagged {
    header: Header,
    a: L1Map<[u64; 4], u64>,
    b: L1Map<[u64; 1], [u64; 4]>,
    first: Writer,
    second: Writer,
    metrics: Metrics,
}
#[repr(u64)]
enum Mode {
    A,
    B,
}
#[repr(C)]
struct Header(Mode, [u64; 3]);
#[repr(u64)]
enum State {
    A,
    B,
    C,
}
type Packet = Option<Tagged>;
#[inline(never)]
pub fn entry() {
    // Retain the existing standalone second-map users in this compilation unit.
    ext::run_all(1);
    std::hint::black_box((
        std::ptr::drop_in_place::<Packet> as unsafe fn(*mut _),
        std::ptr::drop_in_place::<L1Map<[u64; 1], [u64; 4]>> as unsafe fn(*mut _),
        std::ptr::drop_in_place::<Metrics> as unsafe fn(*mut _),
    ));
}
const _: () = assert!(size_of::<Packet>() == 0x420);
#[path = "../../../research/work-items/RE-002-node115-sysroot-residual-census/harnesses/rsc4_mapdrop_e/lib/src/lib.rs"]
mod ext;
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Tagged, header) == 0);
    assert!(offset_of!(Tagged, a) == 0x3e0);
    assert!(offset_of!(Tagged, b) == 0x400);
    assert!(offset_of!(Tagged, first) == 0x280);
    assert!(offset_of!(Tagged, second) == 0x330);
    assert!(offset_of!(Tagged, metrics) == 0x20);
    assert!(offset_of!(Metrics, w1) == 0x98);
    assert!(offset_of!(Metrics, w2) == 0x148);
};
