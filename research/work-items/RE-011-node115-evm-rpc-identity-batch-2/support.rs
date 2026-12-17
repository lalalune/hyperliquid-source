use std::fmt;
#[repr(C)]
#[derive(Default)]
pub struct Event {
    target: Option<&'static str>,
    meta: u32,
    flags: u16,
}
#[inline(never)]
#[track_caller]
pub fn report(event: Event, msg: fmt::Arguments<'_>) {
    std::hint::black_box((event, msg, core::panic::Location::caller()));
    if std::hint::black_box(false) {
        panic!()
    }
}
#[repr(C)]
pub struct Semaphore {
    waiters: [u8; 24],
    closed: bool,
    permits: usize,
}

impl Semaphore {
    #[inline(always)]
    pub fn new(n: usize) -> Self {
        assert!(n <= usize::MAX >> 3);
        Self {
            waiters: [0; 24],
            closed: false,
            permits: n << 1,
        }
    }
}
pub fn release(x: std::sync::Arc<Semaphore>) {
    drop(x)
}
#[repr(C)]
pub struct Paths {
    pub first: String,
    pub root: String,
    pub tail: [u64; 4],
}
pub static PATHS: std::sync::LazyLock<Paths> = std::sync::LazyLock::new(|| {
    std::hint::black_box(Paths {
        first: String::new(),
        root: String::new(),
        tail: [0; 4],
    })
});
