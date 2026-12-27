#![allow(dead_code, improper_ctypes)]
mod jem_shim;
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
use std::{
    pin::Pin,
    ptr::NonNull,
    sync::atomic::{AtomicUsize, Ordering::*, fence},
    task::{Context, Poll},
};
type Task = Pin<Box<dyn Future<Output = ()> + Send>>;
struct Metrics(NonNull<AtomicUsize>);
unsafe extern "C-unwind" {
    fn slow(v: &mut Metrics);
    fn start_task(task: Task) -> Join;
    fn register(name: &String) -> Metrics;
}
impl Drop for Metrics {
    fn drop(&mut self) {
        unsafe {
            if self.0.as_ref().fetch_sub(1, Release) == 1 {
                fence(Acquire);
                slow(self)
            }
        }
    }
}
#[repr(C)]
struct Header {
    state: AtomicUsize,
    extra: usize,
    table: &'static Table,
}
#[repr(C)]
struct Table {
    a: [usize; 4],
    slow: unsafe fn(NonNull<Header>),
}
struct Join(NonNull<Header>);
impl Drop for Join {
    fn drop(&mut self) {
        unsafe {
            let h = self.0.as_ref();
            if h.state
                .compare_exchange(0xcc, 0x84, AcqRel, Acquire)
                .is_err()
            {
                (h.table.slow)(self.0);
            }
        }
    }
}
impl Future for Join {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}
type Reporter = Box<dyn FnOnce(String) + Send>;
fn outer(name: String, task: Task, report: Reporter) -> impl Future<Output = ()> {
    async move {
        let message = {
            let _metric = unsafe { register(&name) };
            unsafe { start_task(task) }.await;
            String::new()
        };
        report(message);
    }
}
fn save<F>(_: fn(String, Task, Reporter) -> F) -> *const () {
    std::ptr::drop_in_place::<F> as *const ()
}
#[unsafe(no_mangle)]
pub fn retain() -> *const () {
    save(outer)
}
