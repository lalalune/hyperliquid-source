#[path="recovered.rs"] mod recovered;
use recovered::*;
use std::sync::atomic::{AtomicUsize,Ordering};
static CALLS:AtomicUsize=AtomicUsize::new(0);
static BUILDER:AtomicUsize=AtomicUsize::new(0);
static KEY:AtomicUsize=AtomicUsize::new(0);
static VALUE:AtomicUsize=AtomicUsize::new(0);
#[unsafe(no_mangle)]
extern "C" fn estimate_after_kv(b:*const Builder,k:*const Slice,v:*const Slice)->u64 {
    CALLS.fetch_add(1,Ordering::SeqCst);BUILDER.store(b as usize,Ordering::SeqCst);
    KEY.store(k as usize,Ordering::SeqCst);VALUE.store(v as usize,Ordering::SeqCst);101
}
#[test] fn exactly_one_call_and_unchanged_arguments() {
    let mut b=Builder{reserved_00:[0;16],buffer_len:0,reserved_18:[0;40],estimate:100,reserved_48:[0;40],utilization:0.,buckets:0.,annex:0};
    let k=Slice{data:std::ptr::null(),len:123};let v=Slice{data:std::ptr::null(),len:456};
    let mut p=Policy{vtable:0,target:100,deviation:1,align:0,reserved_19:[0;7],builder:&b};
    assert_eq!(unsafe{flush_update(&p,&k,&v)},0);assert_eq!(CALLS.load(Ordering::SeqCst),0);
    b.buffer_len=1;p.builder=&b;
    assert_eq!(unsafe{flush_update(&p,&k,&v)},1);assert_eq!(CALLS.load(Ordering::SeqCst),0);
    b.estimate=99;p.builder=&b;p.deviation=0;
    assert_eq!(unsafe{flush_update(&p,&k,&v)},0);assert_eq!(CALLS.load(Ordering::SeqCst),0);
    p.deviation=98;
    assert_eq!(unsafe{flush_update(&p,&k,&v)},1);assert_eq!(CALLS.load(Ordering::SeqCst),1);
    assert_eq!(BUILDER.load(Ordering::SeqCst),&b as *const Builder as usize);
    assert_eq!(KEY.load(Ordering::SeqCst),&k as *const Slice as usize);
    assert_eq!(VALUE.load(Ordering::SeqCst),&v as *const Slice as usize);
}
