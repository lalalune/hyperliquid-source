// SPDX-License-Identifier: MIT
#[path = "dispatch.rs"] mod dispatch;
use dispatch::*;
use std::panic::{catch_unwind, AssertUnwindSafe};
#[derive(Default)]
struct Spy { events: Vec<&'static str>, seen: Vec<u64>, fail: Option<&'static str>, error: u64, mutate: bool }
impl Spy {
    fn event(&mut self, x: &'static str) { self.events.push(x); if self.fail == Some(x) { panic!("injected helper failure"); } }
}
impl Helpers for Spy {
    fn object(&mut self, out: &mut Output, mut moved: Value) {
        self.seen = moved.to_vec(); moved[8] ^= 1; // mutation must not alias the caller's value
        self.event("object"); *out = [moved[8]; 23];
    }
    fn array(&mut self, out: &mut Output, descriptor: &mut [u64]) {
        self.seen = descriptor.to_vec(); self.event("array"); descriptor[0] = 123; *out = [456; 23];
    }
    fn invalid_type(&mut self, input: &mut Value) -> u64 {
        self.seen = input.to_vec();
        if self.mutate { input[0] = 0; }
        self.event("invalid"); self.error
    }
    fn release(&mut self, _: &mut Value) { self.event("release"); }
}
fn value(tag: u64) -> Value { [tag,11,22,33,44,55,66,77,88] }
#[test] fn nonnegative_tags_are_objects() {
    for tag in [0,1,4,5,7,255,1<<32,(1<<63)-1] {
        let mut v=value(tag); let old=v; let mut o=[99;23]; let mut h=Spy::default();
        deserialize_container(&mut o,&mut v,&mut h);
        assert_eq!(h.events, ["object"]); assert_eq!(h.seen,old); assert_eq!(v,old); assert_eq!(o,[89;23]);
    }
}
#[test] fn exact_array_tag_borrows_payload_and_preserves_helper_result() {
    let mut v=value(ARRAY); let mut o=[99;23]; let mut h=Spy::default();
    deserialize_container(&mut o,&mut v,&mut h);
    assert_eq!(h.events,["array"]); assert_eq!(h.seen,[11,22,33,44,55,66,77,88]);
    assert_eq!(v[0],ARRAY); assert_eq!(v[1],123); assert_eq!(o,[456;23]);
}
#[test] fn rejected_tags_preserve_error_and_untouched_output_tail() {
    for tag in [1<<63,(1<<63)+1,(1<<63)+2,(1<<63)+3,(1<<63)+6,u64::MAX] {
        for error in [0,1,1<<32,1<<63,u64::MAX] {
            let mut v=value(tag); let mut o=[99;23]; let mut h=Spy{error,..Default::default()};
            deserialize_container(&mut o,&mut v,&mut h);
            assert_eq!(h.events,["invalid","release"]); assert_eq!(h.seen,value(tag));
            assert_eq!(&o[..2],&[7,error]); assert_eq!(&o[2..],&[99;21]);
        }
    }
}
#[test] fn release_decision_uses_original_tag() {
    let mut v=value((1<<63)+3); let mut o=[99;23]; let mut h=Spy{mutate:true,error:321,..Default::default()};
    deserialize_container(&mut o,&mut v,&mut h);
    assert_eq!(v[0],0); assert_eq!(h.events,["invalid","release"]); assert_eq!(&o[..2],&[7,321]);
}
#[test] fn invalid_type_unwind_releases_once_without_output_writes() {
    let mut v=value(1<<63); let mut o=[99;23]; let mut h=Spy{fail:Some("invalid"),..Default::default()};
    assert!(catch_unwind(AssertUnwindSafe(||deserialize_container(&mut o,&mut v,&mut h))).is_err());
    assert_eq!(h.events,["invalid","release"]); assert_eq!(o,[99;23]);
}
#[test] fn delegated_unwinds_do_not_double_release() {
    for (tag,helper) in [(ARRAY,"array"),(0,"object")] {
        let mut v=value(tag); let mut o=[99;23]; let mut h=Spy{fail:Some(helper),..Default::default()};
        assert!(catch_unwind(AssertUnwindSafe(||deserialize_container(&mut o,&mut v,&mut h))).is_err());
        assert_eq!(h.events,[helper]); assert_eq!(o,[99;23]);
    }
}
#[test] fn all_selector_bits_and_array_neighbors() {
    for bit in 0..64 {
        let tag=ARRAY^(1u64<<bit); let mut v=value(tag); let mut o=[99;23]; let mut h=Spy::default();
        deserialize_container(&mut o,&mut v,&mut h);
        assert_eq!(h.events, if bit==63 {vec!["object"]} else if bit==0 {vec!["object","release"]} else {vec!["invalid","release"]});
    }
}

#[test] fn negative_selector_five_delegates_then_releases_on_return_and_unwind() {
    for fail in [None,Some("object")] {
        let mut v=value(ARRAY+1); let old=v; let mut o=[99;23]; let mut h=Spy{fail,..Default::default()};
        let result=catch_unwind(AssertUnwindSafe(||deserialize_container(&mut o,&mut v,&mut h)));
        assert_eq!(result.is_err(),fail.is_some());
        assert_eq!(h.events,["object","release"]); assert_eq!(h.seen,old); assert_eq!(v,old);
        assert_eq!(o,if fail.is_some(){[99;23]}else{[89;23]});
    }
}
