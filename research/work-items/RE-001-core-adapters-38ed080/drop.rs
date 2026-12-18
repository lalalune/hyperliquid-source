#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::collections::VecDeque;

struct Level {
    first: Option<usize>,
    last: Option<usize>,
    priority: L1Map<(u64, u32), usize>,
    queue: VecDeque<[u64; 4]>,
    zero: Option<usize>,
    summary: [u64; 2],
}

struct Half(L1Map<u64, Level>);
#[unsafe(no_mangle)]
static PAIR: unsafe fn(*mut [Half; 2]) = std::ptr::drop_in_place;
#[unsafe(no_mangle)]
static ONE: unsafe fn(*mut Half) = std::ptr::drop_in_place;
#[path = "../../../research/work-items/RE-001-node115-l1map-sampler/jem.rs"]
mod jem;

type Point = Option<(Result<String, String>, u64)>;
struct Folder {
    point: Point,
    index: usize,
    best: &'static std::sync::atomic::AtomicUsize,
    direction: bool,
}
#[unsafe(no_mangle)]
static FOLDER: unsafe fn(*mut Folder) = std::ptr::drop_in_place;
const _: () = {
    assert!(size_of::<Level>() == 128);
    assert!(size_of::<Half>() == 32);
    assert!(size_of::<Folder>() == 64);
    assert!(std::mem::offset_of!(Folder, point) == 0);
};
