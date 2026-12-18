//! A layout and ownership probe only. No shell command or process creation.
#[derive(Clone, Default)]
#[repr(C)]
pub struct Request {
    path: std::mem::ManuallyDrop<String>,
    flag: u8,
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
pub fn run(req: &Request) -> anyhow::Result<()> {
    std::hint::black_box((req, std::panic::Location::caller()));
    std::hint::black_box(Ok(()))
}

pub fn make(req: Request) -> impl FnOnce() -> anyhow::Result<()> {
    move || run(&req)
}
