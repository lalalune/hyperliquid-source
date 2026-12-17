use std::collections::HashMap;
use std::hint::black_box;
use std::mem::offset_of;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Direction { In, Out }

#[repr(C)]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Key(Direction, u16);

// Match the drop regions from the independently reconstructed observer layout.
type Window = Option<node115_base::daily_liner::DailyLiner>;

#[repr(C)]
struct Timing {
    prefix: [u64; 5],
    name: String,
    first: std::collections::VecDeque<f64>,
    second: Vec<f64>,
    metadata: [u64; 4],
    first_window: Window,
    second_window: Window,
    tail: [u64; 13],
}

const _: () = assert!(size_of::<Window>() == 0xb0);
const _: () = assert!(size_of::<Timing>() == 0x260);
const _: () = assert!(offset_of!(Timing, name) == 0x28);
const _: () = assert!(offset_of!(Timing, first) == 0x40);
const _: () = assert!(offset_of!(Timing, second) == 0x60);
const _: () = assert!(offset_of!(Timing, first_window) == 0x98);
const _: () = assert!(offset_of!(Timing, second_window) == 0x148);
const _: () = assert!(offset_of!((Key, Timing), 1) == 8);
const _: () = assert!(size_of::<(Key, Timing)>() == 0x268);

#[inline(never)]
fn record(map: &mut HashMap<Key, Timing>, key: Key, value: Timing) {
    black_box(map.entry(key).or_insert(value));
}

fn main() {
    black_box(record as *const ());
    black_box(HashMap::<u64, Timing>::insert as *const ());
    black_box(HashMap::<Key, Timing>::insert as *const ());
    black_box(std::mem::drop::<Timing> as *const ());
    black_box(HashMap::<Key, Timing>::try_reserve as *const ());
    black_box(HashMap::<u64, Timing>::try_reserve as *const ());
    // Vary the number of specializations sharing the raw table code.
    // None of these function pointers are called.
    #[cfg(not(fewer_tables))]
    black_box(HashMap::<Key, String>::try_reserve as *const ());
    black_box((Direction::In, Direction::Out));
}
