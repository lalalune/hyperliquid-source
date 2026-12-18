// MIT. Compile only. Append to the output definitions in the task-release packet.
// Worker, job and submit stand in for opaque, potentially unwinding calls.
use std::sync::Arc;
#[repr(C)]
struct Timing(tokio::sync::OwnedSemaphorePermit, f64);
const _: () = assert!(std::mem::size_of::<Timing>() == 24);

#[repr(C)]
struct Worker([u8; 304], [u64; 5]);
impl Drop for Worker {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        if black_box(false) {
            panic!()
        }
    }
}
struct Request<const C: bool>(Option<u128>, [u128; 31]);
impl<const C: bool> Drop for Request<C> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
        if black_box(false) {
            panic!()
        }
    }
}
#[repr(C)]
struct Work<const C: bool> {
    job: Request<C>,
    context: [u64; 2],
    worker: Arc<Worker>,
    permit: Timing,
}
#[repr(C)]
struct Bound<'a, const C: bool> {
    job: Request<C>,
    permit: &'a Timing,
}
#[repr(C)]
struct Inputs<'a, const C: bool> {
    request: Bound<'a, C>,
    worker: &'a Worker,
    context: &'a (u64, [u64; 2]),
}
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
#[no_mangle]
pub fn submit(
    queue: &[u64; 5],
    input: Inputs<true>,
    mode: u32,
    site: &std::panic::Location,
) -> Output {
    black_box((queue, input, mode, site));
    #[cfg(estimate)]
    let value = Ok(0);
    #[cfg(not(estimate))]
    let value = Output::A;
    black_box(value)
}
#[inline(always)]
fn worker(w: Work<true>) -> Output {
    let owner = &*w.worker;
    let permit = &w.permit;
    let job = w.job;
    let ctx = (0, w.context);
    let inputs = Inputs {
        request: Bound { job, permit },
        worker: owner,
        context: &ctx,
    };
    let result = submit(&owner.1, inputs, 0, std::panic::Location::caller());
    drop(w.permit);
    result
}
fn retain<F: FnOnce() -> Output + Send + 'static>(_: F) {
    black_box(tokio::task::spawn_blocking::<F, Output> as fn(F) -> _);
}
fn start(w: Work<true>) {
    retain(move || worker(w))
}
fn main() {
    black_box(std::ptr::drop_in_place::<Timing> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Work<true>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Arc<Worker>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
    black_box(std::ptr::drop_in_place::<Output> as unsafe fn(_));
    #[cfg(estimate)]
    black_box(std::ptr::drop_in_place::<Api> as unsafe fn(_));
    black_box(start as fn(_) -> _);
}
