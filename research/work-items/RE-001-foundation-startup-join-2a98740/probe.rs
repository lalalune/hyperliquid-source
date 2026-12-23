// MIT. Drop-only layout experiment, never linked or run.
// Offsets are determined by rustc from the values live at each suspension.
// The opaque inputs, pending polls and sink calls do not model poll behavior.
#[cfg(shift)]
type ModeByte = u8;
#[cfg(not(shift))]
type ModeByte = bool;

use std::future::Future;
use std::pin::Pin;
use std::task::{Context as Cx, Poll};
struct Wait([u64; 445]);
impl Drop for Wait {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { sink(4, self as *mut _ as P) }
    }
}
impl Future for Wait {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Cx<'_>) -> Poll<()> {
        Poll::Pending
    }
}
struct Timer([u64; 12]);
impl Drop for Timer {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { sink(6, self as *mut _ as P) }
    }
}
enum Clock {
    A(Arc<Mono>),
    B(Arc<Wall>),
}
struct Delay(Clock, Timer);
impl Future for Delay {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Cx<'_>) -> Poll<()> {
        Poll::Pending
    }
}
use error::NodeError as Failure;
#[used]
static FAIL_DROP: unsafe fn(*mut Failure) = std::ptr::drop_in_place::<Failure>;
extern "Rust" {
    fn delay() -> Delay;
    fn failure() -> Failure;
}
async fn sleep_inner() {
    unsafe { delay() }.await
}
async fn sleep_outer() {
    sleep_inner().await
}
async fn wait(seed: [u64; 5]) {
    let text = black_box(Some(String::new()));
    let prefix = black_box([0u64; 11]);
    Wait([0; 445]).await;
    let problem = unsafe { failure() };
    let meta = black_box([0u64; 6]);
    let transfer = unsafe { failure() };
    let transfer2 = unsafe { failure() };
    black_box((transfer, transfer2));
    sleep_outer().await;
    black_box((prefix, text, &problem, meta));
}
async fn leaf_wait() {
    wait([0; 5]).await
}
fn wait_drop<T>(_: fn([u64; 5]) -> T) -> unsafe fn(*mut T) {
    std::ptr::drop_in_place::<T>
}
#[no_mangle]
pub fn expose_wait() -> *const () {
    wait_drop(wait) as *const ()
}
async fn middle(tmp: [u64; 8]) {
    leaf_wait().await
}
async fn setup(seed: [u64; 18]) {
    let state: Box<Outer<F13>> = unsafe { get_box(seed) };
    #[cfg(shift)]
    let vec = Vec::<u16>::new();
    #[cfg(not(shift))]
    let vec = Vec::<u32>::new();
    let b = black_box(0u8);
    middle([0; 8]).await;
    black_box((b, &vec, state));
}
extern "Rust" {
    fn get_box(seed: [u64; 18]) -> Box<Outer<F13>>;
}
fn pin_drop<T>(_: fn([u64; 18]) -> T) -> unsafe fn(*mut T) {
    std::ptr::drop_in_place::<T>
}
#[no_mangle]
pub fn expose() -> *const () {
    pin_drop(setup) as *const ()
}
#[repr(C)]
struct TaskHeader {
    state: std::sync::atomic::AtomicUsize,
    link: usize,
    table: &'static [unsafe fn(*const TaskHeader); 7],
}
// The fast path relinquishes join interest. The table call covers the slow path.
struct Handle(&'static TaskHeader);
impl Drop for Handle {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::{AcqRel, Relaxed};
        if self
            .0
            .state
            .compare_exchange(0xcc, 0x84, AcqRel, Relaxed)
            .is_err()
        {
            unsafe { (self.0.table[4])(self.0) }
        }
    }
}
impl Future for Handle {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Cx<'_>) -> Poll<()> {
        Poll::Pending
    }
}
extern "Rust" {
    fn spawn(x: Capture, extra: [u64; 4]) -> Handle;
    fn capture() -> Capture;
    fn pair() -> Option<JoinPair>;
}
async fn dispatch(x: Capture, extra: [u64; 4]) {
    unsafe { spawn(x, extra) }.await
}
struct JoinPair(Arc<Local>, (String, u64));
#[repr(C)]
struct Saved(usize, Option<JoinPair>);
#[used]
static KEEP_JOIN: unsafe fn(*mut JoinPair) = std::ptr::drop_in_place::<JoinPair>;
struct Start([u64; 536]);
impl Drop for Start {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { sink(5, self as *mut _ as P) }
    }
}
impl Future for Start {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Cx<'_>) -> Poll<()> {
        Poll::Pending
    }
}
async fn entry(a: Arc<Config>, b: Arc<Remote>, mode: ModeByte) {
    // Extending the storage of this binding across setup changes the cleanup flags.
    let result;
    setup([0; 18]).await;
    result = unsafe { get_box([0; 18]) };
    if black_box(mode != ModeByte::default()) {
        black_box(result);
        startup(None, b, a, [0; 3], 0, 0, 0).await;
        return;
    }
    black_box(b);
    let left = unsafe { get_box([0; 18]) };
    let right = unsafe { get_box([0; 18]) };
    let extra = unsafe { get_box([0; 18]) };
    let item = Saved(black_box(0usize), unsafe { pair() });
    black_box((a, left, right, extra, result));
    dispatch(unsafe { capture() }, [0; 4]).await;
    black_box((mode, &item));
}
fn outer_drop<T>(_: fn(Arc<Config>, Arc<Remote>, ModeByte) -> T) -> unsafe fn(*mut T) {
    std::ptr::drop_in_place::<T>
}
#[no_mangle]
pub fn expose_outer() -> *const () {
    outer_drop(entry) as *const ()
}
extern "Rust" {
    fn begin(v: Option<Vec<u32>>, b: Arc<Remote>, a: Arc<Config>) -> Start;
}
async fn startup(
    v: Option<Vec<u32>>,
    b: Arc<Remote>,
    a: Arc<Config>,
    copy: [u64; 3],
    d: u16,
    e: u8,
    f: u8,
) {
    black_box((copy, d, e, f));
    unsafe { begin(v, b, a) }.await
}
fn startup_drop<T>(
    _: fn(Option<Vec<u32>>, Arc<Remote>, Arc<Config>, [u64; 3], u16, u8, u8) -> T,
) -> unsafe fn(*mut T) {
    std::ptr::drop_in_place::<T>
}
#[no_mangle]
pub fn expose_start() -> *const () {
    startup_drop(startup) as *const ()
}
#[cfg(not(inlined))]
#[used]
static CONSENSUS_DROP: unsafe fn(*mut error::ConsensusError) =
    std::ptr::drop_in_place::<error::ConsensusError>;
#[cfg(not(inlined))]
#[used]
static STRING_DROP: unsafe fn(*mut String) = std::ptr::drop_in_place::<String>;
#[cfg(not(any(inlined, omit_option)))]
#[used]
static OPTION_DROP: unsafe fn(*mut Option<String>) = std::ptr::drop_in_place::<Option<String>>;
