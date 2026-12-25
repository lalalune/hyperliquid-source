#[path = "../src/cleanup.rs"]
mod cleanup;
use node115_risk_adl_slice_drop::{drop_elements, Entry, View};

// Mirrors the private repr(C) header. Backing words have no Rust destructor.
#[repr(C)]
struct Header {
    capacity: usize,
    ptr: *mut Entry,
    len: usize,
}
const _: () = {
    assert!(std::mem::size_of::<View>() == std::mem::size_of::<Header>());
    assert!(std::mem::align_of::<View>() == std::mem::align_of::<Header>());
    assert!(std::mem::size_of::<Entry>() == 648);
    assert!(std::mem::align_of::<Entry>() == 8);
};
use std::sync::Mutex;

static EVENTS: Mutex<Vec<(usize, usize, i32)>> = Mutex::new(Vec::new());

#[export_name = "_rjem_sdallocx"]
extern "C" fn observe(ptr: *mut u8, bytes: usize, flags: i32) {
    EVENTS.lock().unwrap().push((ptr as usize, bytes, flags));
}

#[test]
fn connected_cleanup() {
    // Physical field order differs from destructor order. Token pointers
    // are observed only. Nonzero high tag halves catch 64-bit comparisons.
    let mut entries = Vec::with_capacity(1024);
    let mut expected = Vec::new();
    for case in 0..1024usize {
        let mut words = [u64::MAX; 81];
        for (bit, offset) in [(8, 48), (9, 336)] {
            words[offset / 8] = 0xabcd000000000001 + ((case >> bit) & 1) as u64;
        }
        for (slot, offset) in [88, 184, 376, 472].into_iter().enumerate() {
            words[offset / 8] = [0, 1 << 63, 1, 17 + slot as u64][(case >> (2 * slot)) & 3];
            words[offset / 8 + 1] = (case * 4 + slot + 1) as u64 * 4096;
        }
        for (index, skip) in [
            (23, false),
            (11, case & 256 != 0),
            (59, false),
            (47, case & 512 != 0),
        ] {
            let count = words[index] as usize;
            if !skip && (1..=20).contains(&count) {
                expected.push((words[index + 1] as usize, count * 32, 0));
            }
        }
        entries.push(words);
    }
    let ptr = entries.as_mut_ptr().cast::<Entry>();
    let capacity = entries.capacity();
    let mut view = Header {
        capacity,
        ptr,
        len: 0,
    };
    unsafe { drop_elements(&mut *std::ptr::addr_of_mut!(view).cast::<View>()) };
    assert!(EVENTS.lock().unwrap().is_empty());
    view.len = entries.len();
    unsafe { drop_elements(&mut *std::ptr::addr_of_mut!(view).cast::<View>()) };
    assert_eq!((view.capacity, view.ptr, view.len), (capacity, ptr, 1024));
    let actual = EVENTS.lock().unwrap();
    assert_eq!(actual.len(), 1536);
    for (got, want) in actual.iter().zip(&expected) {
        assert_eq!(got, want);
    }
    if std::env::var_os("ADL_TRACE").is_some() {
        for (p, size, flags) in actual.iter() {
            println!("release {p} {size} {flags}");
        }
    }
}
