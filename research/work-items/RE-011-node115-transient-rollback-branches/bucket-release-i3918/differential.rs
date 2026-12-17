use model::rehash::{
    Guard,
    release::{SizedRelease, slot_release},
};
use physical::{Address, Lanes, Slots};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

// Single-threaded observation. Only arm the recorder during destruction.
struct Observe;
static EXPECT: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicUsize = AtomicUsize::new(0);
static SIZE: AtomicUsize = AtomicUsize::new(0);
static ALIGN: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Observe {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if EXPECT.load(Relaxed) != 0 {
            COUNT.fetch_add(1, Relaxed);
            SIZE.store(l.size(), Relaxed);
            ALIGN.store(l.align(), Relaxed);
            EXPECT.store(p as usize, Relaxed);
        }
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static HEAP: Observe = Observe;
fn main() {
    for capacity in [0, 1, 3, 4, 7, 8, 14, 15, 28, 29, 56, 57, 112, 113, 1024] {
        let mut slots = Slots::default();
        slots.reserve(capacity);
        if capacity > 0 {
            slots.insert(Lanes([1; 4]), Lanes([2; 4]));
        }
        let row = (Address([42; 20]), slots);
        assert_eq!(size_of_val(&row), 64);
        let addr = std::ptr::addr_of!(row.1) as usize;
        assert_eq!(addr - std::ptr::addr_of!(row) as usize, 24);
        // Read only the two map words, never tuple padding.
        let raw = std::ptr::addr_of!(row.1).cast::<usize>();
        let (control, mask) = unsafe { (raw.read(), raw.add(1).read()) };
        assert_eq!(
            row.1.capacity(),
            if mask < 8 { mask } else { (mask + 1) * 7 / 8 }
        );
        let mut ctrl = [255; 48];
        ctrl[1] = 128;
        ctrl[33] = 128;
        ctrl[19] = 128;
        ctrl[12] = 7;
        ctrl[44] = 7;
        let mut guard = Guard {
            controls: &mut ctrl,
            items: 3,
            growth_left: 0,
        };
        let mut headers = 0;
        let mut result = None;
        guard.unwind_addresses(
            |d| {
                headers += 1;
                match d {
                    128 => (0, 0),
                    1280 => (control, mask),
                    _ => panic!(),
                }
            },
            |req| assert!(result.replace(req).is_none()),
        );
        assert_eq!((headers, guard.items, guard.growth_left), (2, 1, 27));
        COUNT.store(0, Relaxed);
        EXPECT.store(1, Relaxed);
        drop(row);
        let base = EXPECT.swap(0, Relaxed);
        assert_eq!(COUNT.load(Relaxed), usize::from(capacity != 0));
        if capacity == 0 {
            assert!(result.is_none())
        } else {
            assert_eq!(ALIGN.load(Relaxed), 16);
            assert_eq!(
                result,
                Some(SizedRelease {
                    base,
                    bytes: SIZE.load(Relaxed),
                    flags: 0
                })
            );
        }
        println!(
            "requested={capacity} mask={mask} release={:?}",
            result.map(|r| (r.bytes, r.flags))
        );
    }
    // Invert the target's odd scale to exercise the second JE and SETB.
    for bytes in 0..=17usize {
        let mask = bytes.wrapping_sub(81).wrapping_mul(0xfc0fc0fc0fc0fc1);
        let result = slot_release(3, mask);
        assert_eq!(
            result.map(|r| (r.bytes, r.flags)),
            match bytes {
                0 => None,
                1..=15 => Some((bytes, 4)),
                _ => Some((bytes, 0)),
            }
        );
    }
    println!("18 synthetic size boundaries passed");
}
