use crate::opaque;

/// Stand-in for 0x15d63c0.
#[inline(never)]
pub fn supervise(name: &str, work: Box<dyn FnOnce() + Send>) {
    unsafe { opaque(name.as_ptr()) };
    let name = name.to_string();
    std::thread::spawn(move || {
        work();
        drop(name)
    });
}

/// Stand-in for 0x15ed960.
#[inline(never)]
pub fn seconds(value: f64) -> std::time::Duration {
    crate::work((&raw const value).cast());
    std::time::Duration::from_secs_f64(value)
}

#[inline]
pub fn sleep(value: f64) {
    std::thread::sleep(seconds(value))
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
