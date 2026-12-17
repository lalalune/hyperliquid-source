// SPDX-License-Identifier: MIT
// Independently authored from the packet's instruction and LSDA observations.
// Dependencies are injected: this does not link to or execute captured code.
#![allow(clippy::missing_safety_doc)]
#[repr(C)]
pub struct Job {
    pub old: [u64; 4],
    pub arg20: u64,
    pub arg28: u64,
    pub end: *const u64,
    pub start: *const u64,
    pub pair: *const [u64; 2],
    pub capture: [u8; 64],
}
#[repr(C)]
pub struct Vtable {
    pub destroy: Option<unsafe extern "C-unwind" fn(u64)>,
    pub size: u64,
    pub alignment: u64,
}
pub struct Dependencies {
    pub adapter: unsafe extern "C-unwind" fn(*mut [u64; 4], u64, u8, u64, u64, u64, u64, *const [u8; 64]),
    pub release: unsafe extern "C" fn(u64, u64, u32),
    pub missing: fn() -> !,
    pub underflow: fn() -> !,
}
struct Allocation<'a> { data: u64, table: *const Vtable, deps: &'a Dependencies }
impl Drop for Allocation<'_> {
    fn drop(&mut self) { unsafe {
        // Read after the destructor, as in both the ordinary and landing paths.
        let size = (*self.table).size;
        if size != 0 {
            let align = (*self.table).alignment;
            let log = if align > size || align >= 17 { align.trailing_zeros() } else { 0 };
            (self.deps.release)(self.data, size, log);
        }
    }}
}
/// Single-result cleanup, corresponding to the complete 0x36d3150 FDE.
/// Safety: old must be readable; indirect variants must hold a valid vtable
/// and a payload valid for its destructor. Release must not unwind.
#[no_mangle]
pub unsafe fn cleanup(old: *const [u64; 4], deps: &Dependencies) {
    let word = (*old)[0];
    if word == 3 { return; }
    if word < 3 || word == 4 {
        if word as u32 != 2 && (*old)[1] != 0 {
            (deps.release)((*old)[2], (*old)[1], 0);
        }
    } else {
        let data = (*old)[1];
        let table = (*old)[2] as *const Vtable;
        let allocation = Allocation { data, table, deps };
        if let Some(destroy) = (*table).destroy { destroy(data); }
        drop(allocation);
    }
}
struct OldResult<'a> { job: *const Job, deps: &'a Dependencies, armed: bool }
impl Drop for OldResult<'_> {
    fn drop(&mut self) { if self.armed { unsafe { cleanup(&(*self.job).old, self.deps); } } }
}
/// Complete local helper semantics at 0x35c6260, with injected direct callees.
/// Safety: job/output and referenced words must be valid and non-overlapping;
/// dependency functions must obey their memory contracts. The job is consumed
/// exactly once by its caller; target code does not write a consumed sentinel.
#[no_mangle]
pub unsafe fn consume(out: *mut [u64; 4], job: *const Job, migrated: u8, deps: &Dependencies) -> *mut [u64; 4] {
    let mut guard = OldResult { job, deps, armed: true };
    let tag = (*job).capture[56];
    if tag == 2 { (deps.missing)(); }
    let span = match (*(*job).end).checked_sub(*(*job).start) {
        Some(n) => n,
        None => (deps.underflow)(),
    };
    let pair = *(*job).pair;
    // Copies all 64 bytes, including the seven bytes beyond the tag. The
    // target copies those seven bytes with two overlapping DWORD accesses.
    let capture = (*job).capture;
    (deps.adapter)(out, span, migrated, pair[0], pair[1], (*job).arg20, (*job).arg28, &capture);
    guard.armed = false;
    cleanup(&(*job).old, deps);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    #[derive(Debug, PartialEq)]
    enum Event { Adapter(u64,u8,[u64;4],[u8;64]), Destroy(u64), Release(u64,u64,u32) }
    thread_local! { static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) }; }
    fn push(e: Event) { EVENTS.with(|v| v.borrow_mut().push(e)); }
    fn take() -> Vec<Event> { EVENTS.with(|v| std::mem::take(&mut *v.borrow_mut())) }
    unsafe extern "C" fn release(p:u64,n:u64,a:u32) { push(Event::Release(p,n,a)); }
    unsafe extern "C-unwind" fn destroy(p:u64) { push(Event::Destroy(p)); }
    unsafe extern "C-unwind" fn destroy_panic(p:u64) { destroy(p); panic!("destructor fixture"); }
    unsafe extern "C-unwind" fn adapter(o:*mut [u64;4],n:u64,m:u8,a:u64,b:u64,c:u64,d:u64,k:*const [u8;64]) {
        push(Event::Adapter(n,m,[a,b,c,d],*k)); *o=[1,2,3,4];
    }
    unsafe extern "C-unwind" fn adapter_panic(o:*mut [u64;4],n:u64,m:u8,a:u64,b:u64,c:u64,d:u64,k:*const [u8;64]) {
        adapter(o,n,m,a,b,c,d,k); panic!("adapter fixture");
    }
    fn missing()->! { panic!("missing capture"); }
    fn underflow()->! { panic!("range underflow"); }
    fn deps()->Dependencies { Dependencies { adapter, release, missing, underflow } }
    fn job<'a>(end:&'a u64,start:&'a u64,pair:&'a [u64;2])->Job {
        Job {old:[3,0,0,0],arg20:73,arg28:91,end,start,pair,capture:std::array::from_fn(|i| i as u8)}
    }
    #[test] fn layout_and_complete_packing() {
        assert_eq!(std::mem::size_of::<Job>(),0x88);
        assert_eq!(std::mem::offset_of!(Job,capture),0x48);
        assert_eq!(std::mem::offset_of!(Job,end),0x30);
        assert_eq!(std::mem::offset_of!(Job,start),0x38);
        assert_eq!(std::mem::offset_of!(Job,pair),0x40);
        let (end,start,pair)=(u64::MAX,0,[11,29]); let j=job(&end,&start,&pair);
        for flag in [0,1,2,255] {
            let mut out=[0u64;4]; let p=&mut out as *mut _;
            assert_eq!(unsafe { consume(p,&j,flag,&deps()) },p);
            assert_eq!(out,[1,2,3,4]);
            assert_eq!(take(),vec![Event::Adapter(u64::MAX,flag,[11,29,73,91],j.capture)]);
            assert_eq!(j.capture[56],56); // No consumed-sentinel write.
        }
    }
    #[test] fn zero_span_and_one_record_only() {
        let (n,pair)=(7,[0,0]); let mut j=job(&n,&n,&pair); j.old=[4,12,345,999];
        let mut out=[0;4]; unsafe { consume(&mut out,&j,0,&deps()); }
        assert_eq!(take(),vec![Event::Adapter(0,0,[0,0,73,91],j.capture),Event::Release(345,12,0)]);
    }
    #[test] fn failed_preconditions_release_old_without_adapter() {
        let (end,start,pair)=(0,1,[0,0]); let mut j=job(&end,&start,&pair); j.old=[1,8,55,0];
        for missing_tag in [false,true] {
            j.capture[56]=if missing_tag {2} else {0}; let mut out=[9;4];
            assert!(catch_unwind(AssertUnwindSafe(|| unsafe { consume(&mut out,&j,1,&deps()); })).is_err());
            assert_eq!(take(),vec![Event::Release(55,8,0)]); assert_eq!(out,[9;4]);
        }
    }
    #[test] fn adapter_unwind_releases_old_once() {
        let (n,pair)=(7,[0,0]);let mut j=job(&n,&n,&pair);j.old=[0,16,66,0];
        let mut d=deps();d.adapter=adapter_panic;let mut out=[0;4];
        assert!(catch_unwind(AssertUnwindSafe(|| unsafe {consume(&mut out,&j,1,&d);})).is_err());
        assert_eq!(take(),vec![Event::Adapter(0,1,[0,0,73,91],j.capture),Event::Release(66,16,0)]);
    }
    #[test] fn all_cleanup_tag_branches() {
        for tag in 0..=6 {
            let v=Vtable { destroy:Some(destroy),size:64,alignment:32 };
            let old=if tag>=5 {[tag,77,&v as *const _ as u64,0]} else {[tag,64,77,0]};
            unsafe {cleanup(&old,&deps());}
            let want=match tag {2|3=>vec![],0|1|4=>vec![Event::Release(77,64,0)],_=>vec![Event::Destroy(77),Event::Release(77,64,5)]};
            assert_eq!(take(),want);
        }
        for tag in [0,1,2,3,4] { unsafe {cleanup(&[tag,0,77,0],&deps());} assert!(take().is_empty()); }
    }
    #[test] fn optional_destructor_and_size_alignment_boundaries() {
        for (size,align,want) in [(0,32,None),(16,16,Some(0)),(15,16,Some(4)),(32,32,Some(5)),(64,32,Some(5)),(64,8,Some(0))] {
            let v=Vtable {destroy:None,size,alignment:align};
            unsafe {cleanup(&[5,88,&v as *const _ as u64,0],&deps());}
            assert_eq!(take(),want.map(|a|vec![Event::Release(88,size,a)]).unwrap_or_default());
        }
    }
    #[test] fn destructor_unwind_releases_once_after_adapter() {
        let (n,pair)=(7,[0,0]); let mut j=job(&n,&n,&pair);
        let v=Vtable {destroy:Some(destroy_panic),size:8,alignment:16}; j.old=[5,99,&v as *const _ as u64,0];
        let mut out=[0;4];
        assert!(catch_unwind(AssertUnwindSafe(|| unsafe {consume(&mut out,&j,1,&deps());})).is_err());
        assert_eq!(take(),vec![Event::Adapter(0,1,[0,0,73,91],j.capture),Event::Destroy(99),Event::Release(99,8,4)]);
    }
}
