use std::sync::Once;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
// Two opaque owned parts model the two cleanup edges. No poll body inferred.
#[repr(C)]
struct Pending {
    prefix: [u64; 3],
    handle: Handle,
    timer: Timer,
}
struct Handle {
    _words: [u64; 2],
}
struct Timer {
    _words: [u64; 14],
}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { release(self) }
    }
}
impl Drop for Timer {
    fn drop(&mut self) {
        unsafe { finish(self) }
    }
}
extern "Rust" {
    fn finish(timer: &mut Timer);
}
type Task = Pin<Box<dyn Future<Output = ()>>>;
extern "Rust" {
    fn release(handle: &mut Handle);
    fn create(parameter: f64) -> Pending;
    fn run(task: &mut Pending, cx: &mut Context<'_>) -> Poll<()>;
    fn handoff(name: &str, flag: u8, task: Task);
}
impl Future for Pending {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        unsafe { run(&mut self, cx) }
    }
}
async fn observer(parameter: f64) {
    unsafe { create(parameter) }.await
}

#[inline(never)]
fn submit(name: &str, flag: u8, task: Task) {
    unsafe { handoff(name, flag, task) }
}

#[inline(always)]
fn schedule(label: &str, parameter: f64) {
    static FAMILY: &str = "tokio_scheduled_observer";
    let name = format!("{FAMILY}_{label}");
    let task = observer(parameter);
    use std::alloc::{handle_alloc_error, GlobalAlloc, Layout};
    let layout = Layout::for_value(&task);
    // ALLOC is the global allocator. Initialize once before transferring ownership to Box.
    unsafe {
        let ptr = ALLOC.alloc(layout).cast();
        if ptr == std::ptr::null_mut() {
            handle_alloc_error(layout)
        }
        std::ptr::write(ptr, task);
        submit(&name, 1, Pin::new_unchecked(Box::from_raw(ptr)))
    }
}
static OBSERVERS: Once = Once::new();
#[no_mangle]
pub fn prepare_reporter() {
    OBSERVERS.call_once(|| {
        for (name, parameter) in [("fast", 1.0), ("slow", 30.0)] {
            schedule(name, parameter);
        }
    });
}
pub fn dispatch(name: &str, flag: u8, task: Task) {
    submit(name, flag, task)
}
