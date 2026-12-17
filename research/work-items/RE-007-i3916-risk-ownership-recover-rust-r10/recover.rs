// SPDX-License-Identifier: MIT
// Independently authored from #115 instruction/ownership observations.
use std::sync::atomic::{AtomicUsize, Ordering};
#[repr(C)]
pub struct Latch { pub opaque: usize, pub state: AtomicUsize }
#[repr(C)]
pub struct Metadata { pub drop: Option<unsafe fn(*mut u8)>, pub size: usize, pub align: usize }
#[repr(C)]
pub struct Payload { pub data: *mut u8, pub meta: *const Metadata }
unsafe extern "Rust" {
    fn wait_sibling(worker: *mut u8, state: &AtomicUsize);
    fn resume_payload(payload: Payload) -> !;
}
unsafe extern "C" { fn sized_free(data: *mut u8, size: usize, flags: u32); }
struct Allocation(*mut u8, *const Metadata);
impl Drop for Allocation {
    #[inline(always)]
    fn drop(&mut self) { unsafe {
        let m = &*self.1;
        if m.size != 0 {
            let flags = if m.align > m.size || m.align >= 17 { m.align.trailing_zeros() } else { 0 };
            sized_free(self.0, m.size, flags);
        }
    } }
}
impl Drop for Payload {
    #[inline(always)]
    fn drop(&mut self) { unsafe {
        let _allocation = Allocation(self.data, self.meta);
        if let Some(drop) = (*self.meta).drop { drop(self.data); }
    } }
}
// Caller provides valid owned payload metadata and a live latch/worker pair.
#[no_mangle]
#[inline(never)]
pub unsafe fn recover(worker: *mut u8, latch: &Latch, payload: Payload) -> ! {
    if latch.state.load(Ordering::Relaxed) != 3 {
        wait_sibling(worker, &latch.state);
    }
    resume_payload(payload)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::panic::{catch_unwind, AssertUnwindSafe, resume_unwind};
    static EVENTS: Mutex<Vec<(usize,usize,usize)>> = Mutex::new(Vec::new());
    static FAIL_WAIT: AtomicUsize = AtomicUsize::new(0);
    fn event(a: usize,b:usize,c:usize) { EVENTS.lock().unwrap().push((a,b,c)); }
    #[no_mangle]
    unsafe fn wait_sibling(worker:*mut u8,state:&AtomicUsize) {
        event(1,worker as usize,state as *const _ as usize);
        if FAIL_WAIT.load(Ordering::Relaxed)!=0 { resume_unwind(Box::new(99usize)); }
    }
    #[no_mangle]
    unsafe fn resume_payload(p:Payload)->! {
        let p=std::mem::ManuallyDrop::new(p);
        event(2,p.data as usize,p.meta as usize);
        resume_unwind(Box::new(77usize));
    }
    #[no_mangle]
    unsafe extern "C" fn sized_free(data:*mut u8,size:usize,flags:u32) { event(4,size,flags as usize); assert!(!data.is_null()); }
    unsafe fn drop_probe(data:*mut u8) { event(3,data as usize,0); }
    unsafe fn drop_panics(data:*mut u8) { event(3,data as usize,0); resume_unwind(Box::new(88usize)); }
    #[test]
    fn latch_boundaries_and_payload_transfer() {
        for state in [0,1,2,3,4,usize::MAX] {
            EVENTS.lock().unwrap().clear(); FAIL_WAIT.store(0,Ordering::Relaxed);
            let latch=Latch{opaque:123,state:AtomicUsize::new(state)};
            let meta=Metadata{drop:Some(drop_probe),size:8,align:8}; let mut data=0u64;
            let ptr=(&mut data as *mut u64).cast(); let worker=ptr;
            let e=catch_unwind(AssertUnwindSafe(|| unsafe { recover(worker,&latch,Payload{data:ptr,meta:&meta}) })).unwrap_err();
            assert_eq!(*e.downcast::<usize>().unwrap(),77);
            let mut expected=vec![];
            if state!=3 { expected.push((1,worker as usize,&latch.state as *const _ as usize)); }
            expected.push((2,ptr as usize,&meta as *const _ as usize));
            assert_eq!(*EVENTS.lock().unwrap(),expected);
        }
    }
    #[test]
    fn wait_unwind_owns_original_payload() {
        // Valid size/alignment combinations, including ZST and over-alignment.
        for (size,align,flags) in [(0,1,0),(0,32,5),(8,8,0),(16,16,0),(32,32,5),(64,32,5)] {
            for destructor in [false,true] {
                EVENTS.lock().unwrap().clear(); FAIL_WAIT.store(1,Ordering::Relaxed);
                let latch=Latch{opaque:0,state:AtomicUsize::new(2)};
                let meta=Metadata{drop:if destructor {Some(drop_probe)} else {None},size,align}; let mut data=0u64; let ptr=(&mut data as *mut u64).cast();
                let e=catch_unwind(AssertUnwindSafe(|| unsafe { recover(ptr,&latch,Payload{data:ptr,meta:&meta}) })).unwrap_err();
                assert_eq!(*e.downcast::<usize>().unwrap(),99);
                let mut expected=vec![(1,ptr as usize,&latch.state as *const _ as usize)];
                if destructor { expected.push((3,ptr as usize,0)); }
                if size!=0 { expected.push((4,size,flags)); }
                assert_eq!(*EVENTS.lock().unwrap(),expected);
            }
        }
    }
    #[test]
    fn destructor_unwind_releases_allocation_once() {
        EVENTS.lock().unwrap().clear();
        let meta=Metadata{drop:Some(drop_panics),size:64,align:32}; let mut data=0u64; let ptr=(&mut data as *mut u64).cast();
        let e=catch_unwind(AssertUnwindSafe(|| drop(Payload{data:ptr,meta:&meta}))).unwrap_err();
        assert_eq!(*e.downcast::<usize>().unwrap(),88);
        assert_eq!(*EVENTS.lock().unwrap(),vec![(3,ptr as usize,0),(4,64,5)]);
    }
    #[test]
    fn double_unwind_child() {
        if std::env::var_os("RECOVER_R10_DOUBLE_UNWIND").is_none() { return; }
        FAIL_WAIT.store(1,Ordering::Relaxed);
        let latch=Latch{opaque:0,state:AtomicUsize::new(0)};
        let meta=Metadata{drop:Some(drop_panics),size:64,align:32}; let mut data=0u64;
        let ptr=(&mut data as *mut u64).cast();
        unsafe { recover(ptr,&latch,Payload{data:ptr,meta:&meta}); }
    }

}
