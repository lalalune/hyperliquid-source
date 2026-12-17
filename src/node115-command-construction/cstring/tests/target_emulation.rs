//! Replays rows interpreted from node #115's owned CString converter 0x141e960 and
//! finalizer 0x141e170 (RE-005-node115-varint-cstring-emulation).

use node115_command_construction_cstring::{Error, convert};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static REFUSE: Cell<usize> = const { Cell::new(0) };
    static COUNT: Cell<usize> = const { Cell::new(0) };
    static SIZE: Cell<usize> = const { Cell::new(0) };
}

struct Recorder;

unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ARMED.get() {
            COUNT.set(COUNT.get() + 1);
            SIZE.set(layout.size());
            if COUNT.get() == REFUSE.get() {
                return std::ptr::null_mut();
            }
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Recorder = Recorder;

#[repr(align(8))]
struct Aligned([u8; 64]);

#[test]
fn conversion_matches_target_rows_at_every_alignment() {
    let rows = include_str!("target_emulation.tsv");
    let mut checked = 0;
    for row in rows.lines().skip(1) {
        let field: Vec<&str> = row.split('\t').collect();
        let number = |at: usize| field[at].parse::<usize>().unwrap();
        let (length, align) = (number(0), number(1));
        let mut storage = Aligned([0xee; 64]);
        let input = &mut storage.0[align..align + length];
        for (at, byte) in input.iter_mut().enumerate() {
            *byte = [0x01, 0x80, 0xff, 0x7f, 0x2f][(at + align) % 5];
        }
        for zero in field[2].split(',').filter(|zero| *zero != "-") {
            input[zero.parse::<usize>().unwrap()] = 0;
        }

        REFUSE.set(number(3));
        COUNT.set(0);
        ARMED.set(true);
        let result = convert(input);
        ARMED.set(false);

        assert_eq!(COUNT.get(), 1, "{row}");
        assert_eq!(SIZE.get(), number(7), "{row}");
        match result {
            Ok(bytes) => {
                assert_eq!((field[4], field[6]), ("ok", "input+00"), "{row}");
                assert_eq!(bytes.split_last(), Some((&0, &*input)), "{row}");
            }
            Err(Error::InteriorNul { position, bytes }) => {
                assert_eq!((field[4], field[6]), ("nul", "input"), "{row}");
                assert_eq!(position, number(5), "{row}");
                assert_eq!(bytes, input, "{row}");
            }
            Err(Error::Allocation) => assert_eq!(field[4], "alloc", "{row}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 4231);
}
