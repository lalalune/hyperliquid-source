// SPDX-License-Identifier: MIT
// Independent reconstruction of the observed wrapper, not its job callback.
use std::any::Any;
use std::sync::atomic::{AtomicU64, Ordering, fence};

#[repr(u8)]
pub enum Outcome { Empty, Value(u8), Panic(Box<dyn Any + Send>) }
#[repr(C)]
pub struct Job { pub latch: *mut (), pub operation: *mut (), pub result: Outcome }
#[repr(C)]
pub struct Registry {
    pub head: u64,
    pad0: [u8; 120],
    pub tail: u64,
    pad1: [u8; 232],
    pub counters: AtomicU64,
}
pub type Resolver = unsafe fn(*mut ()) -> *mut ();

#[cfg(not(test))]
unsafe extern "Rust" {
    fn inject(registry: *mut Registry, callback: unsafe fn(*mut Job), job: *mut Job);
    fn callback(job: *mut Job);
    fn wake(sleep: *mut (), count: u32);
    fn wait(latch: *mut ());
    fn access_failed() -> !;
    fn empty_result() -> !;
    fn counter_underflow() -> !;
}

// The range predicate follows cmp/jb at 0x4f0a49a, and the wake decision
// follows the unsigned bit tests through 0x4f0a4b6.
#[inline]
pub fn wake_needed(counters: u64, queue_xor: u64) -> Result<bool, ()> {
    let inactive = (counters as u32) >> 16;
    let sleeping = (counters as u16) as u32;
    let idle = inactive.checked_sub(sleeping).ok_or(())?;
    Ok(sleeping != 0 && (queue_xor >= 2 || idle == 0))
}

/// Pointer and synchronization preconditions are those of the resolved helpers.
/// A successful wait must publish a Value or Panic result. The callback and
/// queue implementation are external dependencies, not reconstructed here.
#[unsafe(no_mangle)]
pub unsafe fn candidate(key: &Resolver, operation: *mut (), registry: *mut Registry) -> u8 {
    let latch = unsafe { key(std::ptr::null_mut()) };
    if latch.is_null() { unsafe { access_failed() } }
    let mut job = Job { latch, operation, result: Outcome::Empty };
    let queue_xor = unsafe { (*registry).head ^ (*registry).tail };
    unsafe { inject(registry, callback, &mut job) };
    fence(Ordering::SeqCst);
    let counters = unsafe { &(*registry).counters };
    let observed = loop {
        let old = counters.load(Ordering::Relaxed);
        if old & (1 << 32) != 0 { break old; }
        if counters.compare_exchange_weak(old, old | (1 << 32), Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            break old | (1 << 32);
        }
    };
    match wake_needed(observed, queue_xor) {
        Err(()) => unsafe { counter_underflow() },
        Ok(true) => unsafe { wake((registry as *mut u8).add(0x158).cast(), 1) },
        Ok(false) => (),
    }
    unsafe { wait(latch) };
    match job.result {
        Outcome::Empty => unsafe { empty_result() },
        Outcome::Value(value) => value,
        Outcome::Panic(payload) => std::panic::resume_unwind(payload),
    }
}

#[cfg(test)]
thread_local! { static EVENTS: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) }; }
#[cfg(test)] fn event(s: &'static str) { EVENTS.with(|e|e.borrow_mut().push(s)); }
#[cfg(test)] unsafe fn callback(_: *mut Job) { unreachable!() }
#[cfg(test)] unsafe fn inject(_: *mut Registry, _: unsafe fn(*mut Job), job: *mut Job) {
    event("inject");
    let j=unsafe { &mut *job };
    j.result = match j.operation as usize {
        256 => Outcome::Empty,
        257 => Outcome::Panic(Box::new(1234_u32)),
        n => Outcome::Value(n as u8),
    };
}
#[cfg(test)] unsafe fn wake(_: *mut (), n:u32) { assert_eq!(n,1); event("wake"); }
#[cfg(test)] unsafe fn wait(_: *mut ()) { event("wait"); }
#[cfg(test)] unsafe fn access_failed()->! { panic!("access") }
#[cfg(test)] unsafe fn empty_result()->! { panic!("empty") }
#[cfg(test)] unsafe fn counter_underflow()->! { panic!("underflow") }

#[cfg(test)] mod tests {
    use super::*;
    fn registry(inactive:u16, sleeping:u16, xor:u64)->Registry {
        Registry { head:0, pad0:[0;120], tail:xor, pad1:[0;232], counters:AtomicU64::new(((inactive as u64)<<16)|sleeping as u64) }
    }
    unsafe fn ready(p:*mut())->*mut(){ assert!(p.is_null()); event("resolve"); std::ptr::dangling_mut::<()>() }
    unsafe fn absent(_: *mut())->*mut(){event("resolve"); std::ptr::null_mut()}
    fn run(key:Resolver, op:usize, r:&mut Registry)->std::thread::Result<u8> {
        EVENTS.with(|e|e.borrow_mut().clear());
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {candidate(&key,op as *mut (),r)}))
    }
    fn events()->Vec<&'static str>{ EVENTS.with(|e|e.borrow().clone()) }
    #[test] fn layout() {
        assert_eq!(std::mem::offset_of!(Registry,tail),0x80);
        assert_eq!(std::mem::offset_of!(Registry,counters),0x170);
        assert_eq!(std::mem::offset_of!(Job,result),16);
        assert_eq!(std::mem::size_of::<Job>(),40);
        let x=Outcome::Value(0xa5);
        let b=unsafe {std::slice::from_raw_parts((&x as *const Outcome).cast::<u8>(),2)};
        assert_eq!(b,[1,0xa5]);
    }
    #[test] fn wake_boundaries() {
        for (idle,sleep,xor,expected) in [(0,0,0,false),(1,0,2,false),(1,1,0,true),(2,1,0,false),(2,1,1,false),(2,1,2,true),(65535,65535,0,true),(65535,1,u64::MAX,true)] {
            assert_eq!(wake_needed(((idle as u64)<<16)|sleep,xor),Ok(expected));
        }
        assert_eq!(wake_needed(1,0),Err(()));
        assert_eq!(wake_needed((1<<16)|2,2),Err(()));
        assert_eq!(wake_needed((u64::MAX & !0xffff_ffff)| (2<<16)|1,0),Ok(false));
    }
    #[test] fn success_and_event_bit() {
        let mut r=registry(2,1,2); assert_eq!(run(ready,255,&mut r).unwrap(),255);
        assert_eq!(events(),["resolve","inject","wake","wait"]);
        assert_eq!(r.counters.load(Ordering::Relaxed),(1<<32)|(2<<16)|1);
        assert_eq!(run(ready,0,&mut r).unwrap(),0);
        r.tail=1;assert_eq!(run(ready,7,&mut r).unwrap(),7);
        assert_eq!(events(),["resolve","inject","wait"]);
    }
    #[test] fn absent_stops_before_inject() {
        let mut r=registry(0,0,0);assert!(run(absent,0,&mut r).is_err());assert_eq!(events(),["resolve"]);
    }
    #[test] fn invalid_count_stops_before_wait() {
        let mut r=registry(0,1,0);assert!(run(ready,0,&mut r).is_err());assert_eq!(events(),["resolve","inject"]);
    }
    #[test] fn empty_and_panic_result() {
        let mut r=registry(0,0,0);assert!(run(ready,256,&mut r).is_err());
        let p=run(ready,257,&mut r).unwrap_err(); assert_eq!(*p.downcast::<u32>().unwrap(),1234);
        assert_eq!(events(),["resolve","inject","wait"]);
    }
}
