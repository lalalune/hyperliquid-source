//! Bucket guard, timed run and observer registry. `create`, `record` and `due` are call-boundary stand-ins.
use chrono::NaiveDateTime;
use lock::Mutex;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::LazyLock;
use std::time::Instant;

/// 608-byte row of the registry; opaque words only fix offsets.
#[repr(C)]
pub struct Observer {
    pub secondary: Option<f64>,
    pub state: [u64; 3],
    pub name: String,
    pub queue: VecDeque<f64>,
    pub samples: Vec<f64>,
    pub other: [u64; 56],
    pub limit: u64,
    pub tail: [u64; 4],
}
const _: () = assert!(std::mem::size_of::<Observer>() == 608);

pub static MAP: LazyLock<Mutex<BTreeMap<String, Observer>>> = LazyLock::new(|| Mutex::new(BTreeMap::new()));

#[inline(never)]
pub fn create(mode: u32, threshold: f64, name: &str) -> Observer {
    black_box((mode, threshold, name));
    black_box(Observer {
        secondary: None,
        state: [0; 3],
        name: name.to_owned(),
        queue: VecDeque::new(),
        samples: vec![],
        other: [0; 56],
        limit: 1000,
        tail: [0; 4],
    })
}

#[track_caller]
#[inline(never)]
pub fn record(observer: &mut Observer, count: u64, seconds: f64) {
    black_box((observer, count, seconds, std::panic::Location::caller()));
}

pub fn unix_millis(time: &NaiveDateTime) -> u64 {
    time.and_utc().timestamp_millis().max(0) as u64
}

pub struct BucketGuard {
    pub period: NonZeroU64,
    pub last: u64,
}

pub struct Decision<'a> {
    name: &'a str,
    due: bool,
    threshold: f64,
    secondary: f64,
}

impl BucketGuard {
    pub fn decide<'a>(&mut self, time: &NaiveDateTime, name: &'a str, threshold: f64, secondary: f64) -> Decision<'a> {
        let bucket = unix_millis(time) / self.period;
        let due = bucket > self.last;
        if due {
            self.last = bucket;
        }
        Decision { name, due, threshold, secondary }
    }
}

impl Decision<'_> {
    #[inline(always)]
    pub fn run(self, work: impl FnOnce()) -> bool {
        if self.due {
            let start = Instant::now();
            work();
            let elapsed = start.elapsed().as_secs_f64();
            let seconds = if elapsed.is_finite() { elapsed } else { 0.0 };
            let mut map = MAP.lock();
            let observer = map
                .entry(self.name.to_owned())
                .or_insert_with(|| observer(&self.name, &self.threshold, &self.secondary));
            record(observer, 1, seconds);
        }
        self.due
    }
}

#[inline(always)]
fn observer(name: &&str, threshold: &f64, secondary: &f64) -> Observer {
    let mut row = create(0, *threshold, &format!("bucket_guard/{}", *name));
    row.secondary = Some(*secondary);
    row.limit = 10;
    row
}

/// 328-byte row returned by the schedule lookup.
pub struct Due {
    pub words: [u64; 38],
    pub list: Vec<u64>,
}

#[inline(never)]
pub fn due(schedule: &mut [u64; 9], time: NaiveDateTime) -> Vec<Due> {
    black_box((schedule, time));
    black_box(vec![])
}

#[derive(Clone, Copy)]
pub struct Halt {
    pub height: u64,
    pub on: bool,
}

extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn free(ptr: *mut u8);
    fn aligned_alloc(align: usize, size: usize) -> *mut u8;
}

#[inline(never)]
pub unsafe extern "C" fn je_malloc(size: usize) -> *mut u8 {
    malloc(size)
}

#[inline(never)]
pub unsafe extern "C" fn je_mallocx(size: usize, flags: i32) -> *mut u8 {
    let align = (1usize << flags).max(16);
    aligned_alloc(align, size.next_multiple_of(align))
}

#[inline(never)]
pub unsafe extern "C" fn je_sdallocx(ptr: *mut u8, size: usize, flags: i32) {
    black_box((size, flags));
    free(ptr)
}

fn flags(layout: Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() { 0 } else { layout.align().trailing_zeros() as i32 }
}

pub struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match flags(layout) {
            0 => je_malloc(layout.size()),
            f => je_mallocx(layout.size(), f),
        }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        je_sdallocx(ptr, layout.size(), flags(layout))
    }
}
