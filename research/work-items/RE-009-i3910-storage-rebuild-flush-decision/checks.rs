#[path="recovered.rs"] mod recovered;
#[path="estimator.rs"] mod estimator;
use recovered::*;
use std::mem::{offset_of,size_of};
fn state(estimate:u64, annex:u8, utilization:f64,buckets:f64)->Builder {
    Builder{reserved_00:[0;16],buffer_len:1,reserved_18:[0;40],estimate,reserved_48:[0;40],utilization,buckets,annex}
}
fn invoke(b:&Builder,target:u64,deviation:u64,align:u8,key:u64,value:u64)->u8 {
    let p=Policy{vtable:0,target,deviation,align,reserved_19:[0;7],builder:b};
    unsafe {flush_update(&p,&Slice{data:std::ptr::null(),len:key},&Slice{data:std::ptr::null(),len:value})}
}
#[test] fn layout() {
    assert_eq!(offset_of!(Builder,buffer_len),16); assert_eq!(offset_of!(Builder,estimate),64);
    assert_eq!(offset_of!(Builder,utilization),112);assert_eq!(offset_of!(Builder,buckets),120);assert_eq!(offset_of!(Builder,annex),128);
    assert_eq!(offset_of!(Policy,builder),32);assert_eq!(offset_of!(Policy,align),24);
    assert_eq!(size_of::<Builder>(),size_of::<estimator::EstimateState>());
}
#[test] fn decision_matrix() {
    let mut count=0;
    for current in [0u64,1,10,99,100,101,u64::MAX-4,u64::MAX] {
    for target in [0u64,1,10,99,100,101,u64::MAX] {
    for deviation in [0u64,1,10,99,100,u64::MAX] {
    for align in [0u8,1,2,255] {
    for len in [0u64,1,127,128,u64::MAX] {
        let b=state(current,0,0.,0.);
        // interval=counter=0: restart overhead 8; value=0 contributes one group.
        let groups=if len==0 {1} else {(64-len.leading_zeros() as u64).div_ceil(7)};
        let next=current.wrapping_add(len).wrapping_add(9+groups);
        let expected=if current>=target {1} else if deviation==0 {0}
            else if align!=0 {(next.wrapping_add(5)>target) as u8}
            else {(next>target && current>deviation) as u8};
        assert_eq!(invoke(&b,target,deviation,align,len,0),expected,"{current} {target} {deviation} {align} {len}");
        count+=1;
    }}}}}
    assert_eq!(count,6720);
}
#[test] fn empty_and_strict_edges() {
    let mut b=state(u64::MAX,255,1.,3.);b.buffer_len=0;
    assert_eq!(invoke(&b,0,1,255,0,0),0);
    b=state(90,0,0.,0.);
    assert_eq!(invoke(&b,100,89,0,0,0),0); // next equals target
    assert_eq!(invoke(&b,99,90,0,0,0),0); // current equals deviation
    assert_eq!(invoke(&b,99,89,0,0,0),1);
    assert_eq!(invoke(&b,105,1,1,0,0),0); // next+5 equals target
    assert_eq!(invoke(&b,104,1,1,0,0),1);
    assert_eq!(invoke(&b,104,0,1,0,0),0); // deviation disables aligned too
}
#[test] fn annex_and_noncanonical() {
    for flag in [1,2,255] {
        for (buckets,extra) in [(0.,3u64),(1.,3),(2.,5),(65535.,65537),(65536.,3),(-1.,65537),(-2147483648.,3),(2147483647.,65537),(2147483648.,3),(f64::NAN,3),(f64::INFINITY,3),(f64::NEG_INFINITY,3)] {
            let b=state(10,flag,1.,buckets);
            assert_eq!(invoke(&b,10+extra,0,0,0,0),flag);
            assert_eq!(invoke(&b,11+extra,0,0,0,0),0);
        }
        for util in [0.,-1.,f64::NAN,f64::NEG_INFINITY] {
            let b=state(10,flag,util,999.);
            assert_eq!(invoke(&b,10,0,0,0,0),flag);
            assert_eq!(invoke(&b,11,0,0,0,0),0);
        }
        let b=state(u64::MAX,flag,1.,0.);
        assert_eq!(invoke(&b,3,0,0,0,0),0); // current wraps to 2
        assert_eq!(invoke(&b,2,0,0,0,0),flag);
    }
}
#[test] fn trailer_wrap() {
    let b=state(1,0,0.,0.);
    // Key max-20 uses ten groups: next=max-1; adding five wraps to three.
    assert_eq!(invoke(&b,4,1,1,u64::MAX-20,0),0);
    assert_eq!(invoke(&b,2,1,1,u64::MAX-20,0),1);
}
