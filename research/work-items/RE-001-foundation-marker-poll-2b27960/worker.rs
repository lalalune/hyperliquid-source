//! A layout and ownership probe only. No shell command or process creation.
#[derive(Clone, Default)]
#[repr(C)]
pub struct Request {
    path: std::mem::ManuallyDrop<String>,
}

impl Drop for Request {
    fn drop(&mut self) {
        // SAFETY: path is private, initialized on construction, and only
        // taken here. ManuallyDrop suppresses a second drop by field glue.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.path) }
    }
}

#[track_caller]
#[inline(never)]
pub fn run(path: &str) -> anyhow::Result<()> {
    std::hint::black_box((path, std::panic::Location::caller()));
    std::hint::black_box(Ok(()))
}

pub fn make(path: Request) -> impl FnOnce() -> anyhow::Result<()> {
    move || run(&path.path)
}

pub fn discard(path: Request) -> impl FnOnce() -> anyhow::Result<()> {
    move || { drop(run(&path.path)); Ok(()) }
}
