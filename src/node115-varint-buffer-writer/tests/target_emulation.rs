//! Replays rows interpreted from node #115's writer 0x5822910 and its growth helpers
//! (RE-005-node115-varint-cstring-emulation), including capacity and refused requests.

use node115_varint_buffer_writer::{Error, write_u64};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static REFUSE: Cell<usize> = const { Cell::new(0) };
    static COUNT: Cell<usize> = const { Cell::new(0) };
    static SIZES: Cell<[usize; 4]> = const { Cell::new([0; 4]) };
}

struct Recorder;

fn admit(size: usize) -> bool {
    if !ARMED.get() {
        return true;
    }
    let count = COUNT.get();
    let mut sizes = SIZES.get();
    sizes[count] = size;
    SIZES.set(sizes);
    COUNT.set(count + 1);
    count + 1 != REFUSE.get()
}

unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if admit(layout.size()) {
            unsafe { System.alloc(layout) }
        } else {
            std::ptr::null_mut()
        }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if admit(size) {
            unsafe { System.realloc(pointer, layout, size) }
        } else {
            std::ptr::null_mut()
        }
    }
}

#[global_allocator]
static ALLOCATOR: Recorder = Recorder;

#[test]
fn bytes_capacity_and_refusals_match_target_rows() {
    let rows = include_str!("target_emulation.tsv");
    let mut checked = 0;
    for row in rows.lines().skip(1) {
        let field: Vec<&str> = row.split('\t').collect();
        let number = |at: usize| field[at].parse::<usize>().unwrap();
        let value: u64 = field[0].parse().unwrap();
        let mut vector = Vec::with_capacity(number(1));
        vector.extend((0..number(2)).map(|at| 0xc0 + at as u8));
        assert_eq!(vector.capacity(), number(1), "{row}");

        REFUSE.set(number(3));
        COUNT.set(0);
        ARMED.set(true);
        let result = write_u64(&mut vector, value);
        ARMED.set(false);

        let outcome = match result {
            Ok(()) => "ok",
            Err(Error::PrefixGrowth) => "prefix",
            Err(Error::PayloadGrowth) => "payload",
        };
        assert_eq!(outcome, field[4], "{row}");
        assert_eq!(vector.capacity(), number(5), "{row}");
        assert_eq!(vector.len(), number(6), "{row}");
        let bytes: String = vector.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(bytes, field[7].trim_matches('-'), "{row}");
        let requests: Vec<String> = SIZES.get()[..COUNT.get()]
            .iter()
            .map(usize::to_string)
            .collect();
        assert_eq!(requests.join(","), field[8].trim_matches('-'), "{row}");
        checked += 1;
    }
    assert_eq!(checked, 3045);
}
