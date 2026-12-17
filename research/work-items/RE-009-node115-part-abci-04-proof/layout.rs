//! Static codegen only. External scan and collection destruction stand for
//! separate FDEs. Tests substitute owned fixtures at those two boundaries.
extern crate alloc;
use alloc::vec::Vec;
#[repr(C)]
pub struct Collections {
    first: [usize; 4],
    second: [usize; 4],
}
impl Drop for Collections {
    fn drop(&mut self) {
        unsafe { release(self) }
    }
}
#[repr(C)]
pub struct Row {
    height: u64,
    data: Collections,
    digest: [u8; 32],
}
#[repr(C)]
pub struct Tracker {
    history: [usize; 9],
    ready: Vec<Row>,
    pending: [usize; 4],
    maximum: u64,
    delay: f64,
}
#[repr(C)]
pub struct Scan<'a> {
    registry: &'a usize,
    history: &'a mut [usize; 9],
    ready: &'a mut Vec<Row>,
    delay: &'a f64,
    now: &'a [u32; 3],
    count: &'a mut usize,
    budget: &'a usize,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn release_impl(c: &mut Collections);
    fn scan_impl(p: &mut [usize; 4], s: Scan);
}
#[unsafe(no_mangle)]
pub fn drain(t: &mut Tracker, registry: &usize, now: &[u32; 3]) -> Vec<Row> {
    let budget = t.pending[3].saturating_sub(1000);
    let mut count = 0;
    unsafe {
        scan(
            &mut t.pending,
            Scan {
                registry,
                history: &mut t.history,
                ready: &mut t.ready,
                delay: &t.delay,
                now,
                count: &mut count,
                budget: &budget,
            },
        )
    };
    take_ready(&mut t.ready, |r| r.data.first[3] != 0)
}
#[inline(never)]
unsafe fn scan(p: &mut [usize; 4], s: Scan) {
    unsafe { scan_impl(p, s) }
}
#[inline(never)]
unsafe fn release(c: &mut Collections) {
    unsafe { release_impl(c) }
}

mod queue;
use queue::take_ready;
fn main() {
    std::hint::black_box(drain as *const ());
}

#[cfg(test)]
thread_local! {
    static DROPS: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
unsafe fn scan_impl(p: &mut [usize; 4], s: Scan) {
    assert_eq!(*s.count, 0);
    assert_eq!(*s.budget, if p[3] > 1000 { 1 } else { 0 });
    s.ready.push(row(4, true));
}

#[cfg(test)]
unsafe fn release_impl(c: &mut Collections) {
    let id = c.second[0];
    DROPS.with_borrow_mut(|d| d.push(id));
    assert_ne!(c.second[1], 1, "synthetic destructor failure");
}

#[cfg(test)]
fn row(id: usize, keep: bool) -> Row {
    Row {
        height: id as u64,
        data: Collections {
            first: [0, 0, 0, if keep { usize::MAX } else { 0 }],
            second: [id, 0, 0, 1],
        },
        digest: [id as u8; 32],
    }
}

#[test]
fn both_cleanup_entries_and_normal_return() {
    for (pending, fail) in [(999, None), (1000, Some(1)), (1001, Some(3))] {
        let mut t = Tracker {
            history: [0; 9],
            ready: (0..4).map(|i| row(i, i % 2 == 0)).collect(),
            pending: [0, 0, 0, pending],
            maximum: 0,
            delay: 0.,
        };
        if let Some(i) = fail {
            t.ready[i].data.second[1] = 1;
        }
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drain(&mut t, &0, &[0; 3])));
        assert_eq!(t.ready.capacity(), 0);
        assert_eq!(result.is_err(), fail.is_some());
        if let Ok(rows) = result {
            assert_eq!(rows.iter().map(|r| r.height).collect::<Vec<_>>(), [0, 2, 4]);
            assert_eq!(DROPS.with_borrow(Clone::clone), [1, 3]);
        }
        let mut dropped = DROPS.take();
        dropped.sort_unstable();
        assert_eq!(dropped, [0, 1, 2, 3, 4]);
    }
}
