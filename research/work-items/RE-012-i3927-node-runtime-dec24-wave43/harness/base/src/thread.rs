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

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
