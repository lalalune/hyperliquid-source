use std::{any::Any, cell::UnsafeCell, mem::offset_of, ptr::drop_in_place};

// Layout hypotheses, following the three states of a Rayon stack job.
// Captures have the size and initial niche observed in each stack frame.
enum Outcome<T> {
    Waiting,
    Done(T),
    Panicked(Box<dyn Any + Send>),
}

type Verification = Result<(), QcError>;

#[repr(C)]
struct Task {
    captures: UnsafeCell<Option<(&'static u64, [u64; 6])>>,
    result: UnsafeCell<Outcome<Verification>>,
    latch: [u64; 4],
}

const _: () = {
    assert!(size_of::<Verification>() == 72);
    assert!(size_of::<Outcome<Verification>>() == 72);
    assert!(offset_of!(Task, result) == 56);
    assert!(offset_of!(Task, latch) == 128);
    assert!(size_of::<Task>() == 160);
};

fn main() {
    black_box(drop_in_place::<Drain> as *const ());
    black_box(drop_in_place::<Inline> as *const ());
    black_box(drop_in_place::<QcError> as *const ());
    black_box(drop_in_place::<Task> as *const ());
}

#[repr(C)]
struct Span<'a> {
    pointers: [&'a u64; 3],
    remaining: &'a mut [(*const u8, *const u8)],
    tail: [u64; 4],
}
impl Drop for Span<'_> {
    fn drop(&mut self) {
        let _remaining = std::mem::take(&mut self.remaining);
    }
}

#[repr(C)]
struct Drain {
    captures: UnsafeCell<Option<Span<'static>>>,
    result: UnsafeCell<Outcome<Verification>>,
    latch: [u64; 4],
}

#[repr(C)]
struct Inline {
    captures: UnsafeCell<Option<(&'static u64, [u64; 9])>>,
    result: UnsafeCell<Outcome<Verification>>,
    latch: [u64; 4],
}

const _: () = {
    assert!(offset_of!(Inline, result) == 80);
    assert!(offset_of!(Drain, result) == 72);
    assert!(offset_of!(Span, remaining) == 24);
};
