// Independently authored from #115 static observations. MIT.
// Opaque ABI representatives; original generic types are NOT established.
use std::sync::atomic::{AtomicU64, Ordering, fence};
const EMPTY: u64 = 0x8000_0000_0000_0001;
#[repr(C)]
pub struct Pool {
    head: AtomicU64, pad0: [u8;120], tail: AtomicU64, pad1: [u8;208],
    sleep: [u8;24], state: AtomicU64,
}
#[repr(C)]
pub struct Job { latch: *mut (), capture: *mut (), result: [u64;5] }
pub type Accessor = unsafe fn(*mut ()) -> *mut ();
#[cfg(not(test))]
mod boundary {
    use super::*;
    unsafe extern "Rust" {
        pub fn push(pool: *const Pool, execute: unsafe fn(*mut Job), job: *mut Job);
        pub fn execute(job: *mut Job);
        pub fn wait(latch: *mut ());
        pub fn wake(sleep: *const u8, count: usize);
        pub fn resume(data: u64, vtable: u64) -> !;
        pub fn access_error() -> !;
        pub fn cleanup(job: *mut Job);
    }
}
struct Guard(*mut Job);
impl Drop for Guard { fn drop(&mut self) { unsafe { boundary::cleanup(self.0) } } }
// One observed load/CAS loop; chosen SeqCst ordering is conservative. x86 code
// alone does not distinguish all Rust memory-order variants.
fn publish(state: &AtomicU64) -> u64 {
    fence(Ordering::SeqCst);
    loop {
        let old = state.load(Ordering::Relaxed);
        if old & (1 << 32) != 0 { return old; }
        let new = old | (1 << 32);
        if state.compare_exchange_weak(old,new,Ordering::SeqCst,Ordering::Relaxed).is_ok() { return new; }
    }
}
fn needs_wake(state: u64, difference: u64) -> bool {
    let low = state & 0xffff;
    let high = (state >> 16) & 0xffff;
    assert!(high >= low, "attempt to subtract with overflow");
    low != 0 && !(difference < 2 && high != low)
}
fn result_kind(tag: u64) -> u64 {
    if tag <= 0x8000_0000_0000_0000 { 1 } else { tag.wrapping_sub(EMPTY) }
}
#[unsafe(no_mangle)]
pub unsafe fn recovered(key: &Accessor, capture: *mut (), pool: *const Pool) -> [u64;5] {
    let latch = unsafe { key(std::ptr::null_mut()) };
    if latch.is_null() { unsafe { boundary::access_error() } }
    // Unobserved inactive payload bytes are initialized for defined Rust reads.
    let mut job = Job { latch, capture, result: [0,EMPTY,0,0,0] };
    let guard = Guard(&mut job);
    let pool = unsafe { &*pool };
    let difference = pool.head.load(Ordering::Relaxed) ^ pool.tail.load(Ordering::Relaxed);
    unsafe { boundary::push(pool,boundary::execute,&mut job) };
    let state = publish(&pool.state);
    if needs_wake(state,difference) { unsafe { boundary::wake(pool.sleep.as_ptr(),1) }; }
    unsafe { boundary::wait(job.latch) };
    // The target retains a job cleanup landing pad through the wait call.
    std::mem::forget(guard);
    match result_kind(job.result[1]) {
        1 => (),
        2 => unsafe { boundary::resume(job.result[2],job.result[3]) },
        _ => panic!("internal error: entered unreachable code"),
    }
    if job.result[1] == EMPTY { unsafe { boundary::access_error() } }
    job.result
}
#[cfg(test)]
mod boundary {
    use super::*;
    use std::cell::RefCell;
    #[derive(Clone)]
    pub struct Fixture { pub out: [u64;5], pub events: Vec<&'static str>, pub fail: &'static str }
    thread_local! { pub static FIX: RefCell<Fixture> = RefCell::new(Fixture{out:[11,22,33,44,55],events:vec![],fail:""}); }
    fn event(e: &'static str) { FIX.with(|f| { let mut f=f.borrow_mut(); f.events.push(e); if f.fail==e { panic!("fixture failure {e}"); } }); }
    pub unsafe fn execute(_: *mut Job) { panic!("not executed by static-boundary fixture") }
    pub unsafe fn push(_: *const Pool, _: unsafe fn(*mut Job), job: *mut Job) { event("push"); unsafe { (*job).result=FIX.with(|f|f.borrow().out) }; }
    pub unsafe fn wait(_: *mut ()) { event("wait"); }
    pub unsafe fn wake(_: *const u8,n: usize) { assert_eq!(n,1);event("wake"); }
    pub unsafe fn resume(a:u64,b:u64)->! { assert_eq!((a,b),(33,44));event("resume");panic!("resume marker") }
    pub unsafe fn access_error()->! { event("access");panic!("TLS unavailable") }
    pub unsafe fn cleanup(_: *mut Job) { event("cleanup"); }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind,AssertUnwindSafe};
    fn pool(state:u64,head:u64,tail:u64)->Pool { Pool {head:AtomicU64::new(head),pad0:[0;120],tail:AtomicU64::new(tail),pad1:[0;208],sleep:[0;24],state:AtomicU64::new(state)} }
    unsafe fn present(p:*mut())->*mut() { assert!(p.is_null());std::ptr::dangling_mut::<u8>().cast() }
    unsafe fn absent(_: *mut())->*mut() { std::ptr::null_mut() }
    fn reset(tag:u64,fail:&'static str) { boundary::FIX.with(|f|*f.borrow_mut()=boundary::Fixture {out:[11,tag,33,44,55],events:vec![],fail}); }
    fn events()->Vec<&'static str> {boundary::FIX.with(|f|f.borrow().events.clone())}
    fn call(p:&Pool,key:Accessor)->[u64;5] {unsafe {recovered(&key,std::ptr::null_mut(),p)}}
    #[test] fn layout() { assert_eq!(std::mem::offset_of!(Pool,tail),0x80);assert_eq!(std::mem::offset_of!(Pool,sleep),0x158);assert_eq!(std::mem::offset_of!(Pool,state),0x170);assert_eq!(std::mem::size_of::<Job>(),56);assert_eq!(std::mem::offset_of!(Job,result),16); }
    #[test] fn publication_bits() {for old in [0,1,0xffff_ffff,1<<32,u64::MAX,0xffff_0000_0000_0000] {let s=AtomicU64::new(old);assert_eq!(publish(&s),old|(1<<32));assert_eq!(s.load(Ordering::Relaxed),old|(1<<32));} }
    #[test] fn wake_boundaries() { for low in [0,1,2,65534,65535] {for high in [0,1,2,65534,65535] {for delta in [0,1,2,3,u64::MAX] {let got=catch_unwind(||needs_wake(low|(high<<16),delta));if high<low {assert!(got.is_err());}else {assert_eq!(got.unwrap(),low>0 && (delta>=2 || high==low));}}}} }
    #[test] fn tags_and_payload() {for tag in [0,1,u64::MAX>>1,1<<63,EMPTY+1] { reset(tag,"");assert_eq!(call(&pool(0,0,0),present),[11,tag,33,44,55]);assert_eq!(events(),["push","wait"]); } }
    #[test] fn access_failure() {reset(0,"");assert!(catch_unwind(||call(&pool(0,0,0),absent)).is_err());assert_eq!(events(),["access"]);}
    #[test] fn wake_then_wait() {reset(0,"");call(&pool(0x0001_0001,0,0),present);assert_eq!(events(),["push","wake","wait"]);}
    #[test] fn result_failures() {for tag in [EMPTY,EMPTY+2,EMPTY+3,u64::MAX] {reset(tag,"");assert!(catch_unwind(||call(&pool(0,0,0),present)).is_err());let mut expected=vec!["push","wait"];if tag==EMPTY+2 {expected.push("resume");}assert_eq!(events(),expected);} }
    #[test] fn cleanup_on_boundary_unwind() {for fail in ["push","wake","wait"] {reset(0,fail);assert!(catch_unwind(AssertUnwindSafe(||call(&pool(0x0001_0001,0,0),present))).is_err());let ev=events();assert_eq!(ev.last(),Some(&"cleanup"));assert_eq!(ev.iter().filter(|e|**e=="cleanup").count(),1);} }
    #[test] fn corrupt_counter_unwind() {reset(0,"");assert!(catch_unwind(||call(&pool(1,0,0),present)).is_err());assert_eq!(events(),["push","cleanup"]);}
}
