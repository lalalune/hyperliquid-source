// SPDX-License-Identifier: MIT
include!("wrapper.rs");
#[cfg(test)]
mod mocks {
    use super::*;
    use std::cell::RefCell;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    #[no_mangle] static maximum: AtomicUsize = AtomicUsize::new(0);
    #[no_mangle] static mut callsite: Site = Site { metadata: std::ptr::null(), unused: 0, interest: AtomicU8::new(0) };
    #[no_mangle] static template: u8 = 0;
    #[no_mangle] static value_vtable: u8 = 0;
    #[no_mangle] static formatter: u8 = 0;
    #[no_mangle] static panic_message: u8 = 0;
    #[no_mangle] static panic_location: u8 = 0;
    #[derive(Default)] struct State { log: Vec<String>, reg: u8, enable: bool, panic_at: &'static str, expected: [usize;5], replacement: usize }
    thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
    fn stage(name: &'static str) {
        let stop = STATE.with(|s| {let mut s=s.borrow_mut();s.log.push(name.into());s.panic_at==name});
        if stop { panic!("injected {name}"); }
    }
    #[no_mangle] unsafe fn register(site: *const Site) -> u8 {
        assert_eq!(site, &raw const callsite);stage("register"); STATE.with(|s|s.borrow().reg)
    }
    #[no_mangle] unsafe fn enabled(metadata: *const Metadata, interest:u8) -> bool {
        let current=callsite.metadata;assert_eq!(metadata,current);
        STATE.with(|s|s.borrow_mut().log.push(format!("interest={interest}")));
        stage("enabled");STATE.with(|s| { let s=s.borrow(); if s.replacement!=0 {callsite.metadata=s.replacement as *const Metadata;} s.enable })
    }
    #[no_mangle] unsafe fn cleanup(value:*mut Owned) {
        STATE.with(|s|assert_eq!((*value).0,s.borrow().expected));stage("cleanup");
    }
    #[no_mangle] unsafe fn failed(message:*const u8,len:usize,location:*const u8)->! {
        assert_eq!(message,&raw const panic_message);assert_eq!(len,34);assert_eq!(location,&raw const panic_location);
        stage("fieldset-zero");panic!("fieldset-zero");
    }
    #[no_mangle] unsafe fn emit(event:&Event) {
        assert_eq!(event.parent_tag,1);let current=callsite.metadata;assert_eq!(event.metadata,current);
        let vs=&*event.values; assert_eq!(vs.count,1);assert_eq!(vs.fields,&(*callsite.metadata).fields as *const _);
        let v=&*vs.entries;assert_eq!(v.vtable,&raw const value_vtable);
        assert_eq!((*v.field).words,(*callsite.metadata).fields);assert_eq!((*v.field).index,0);
        let f=&*v.format;assert_eq!(f.template,&raw const template);
        let a=&*f.argument;assert_eq!(a.formatter,&raw const formatter);
        STATE.with(|s|assert_eq!((*a.value).0,s.borrow().expected));stage("emit");
    }
    fn run(max:usize,interest:u8,reg:u8,enable:bool,fields:usize,panic_at:&'static str) -> (bool,Vec<String>) {
        maximum.store(max,Ordering::Relaxed);
        let metadata=Metadata{prefix:[0;6],fields:[0x111,fields,0x333,0x444]};
        unsafe {callsite.metadata=&metadata; (*(&raw const callsite)).interest.store(interest,Ordering::Relaxed);}
        let replacement=Metadata{prefix:[0;6],fields:[0xaaa,1,0xccc,0xddd]};
        let words=[0,usize::MAX,0x1122334455667788,0x8000000000000000,17];
        STATE.with(|s|*s.borrow_mut()=State{log:vec![],reg,enable,panic_at,expected:words,replacement:if panic_at=="rebind" {&replacement as *const _ as usize}else{0}});
        let mut value=std::mem::ManuallyDrop::new(Owned(words));
        let ok=catch_unwind(AssertUnwindSafe(||unsafe{reconstructed(&mut *value)})).is_ok();
        (ok,STATE.with(|s|s.borrow().log.clone()))
    }
    #[test] fn all_interest_and_gate_paths() {
        for max in [0,1,2,usize::MAX] {for i in 0..=255 {for reg in [0,1,2,255] {for enable in [false,true] {
            let (ok,actual)=run(max,i,reg,enable,1,"");assert!(ok);
            // Oracle from native CFG: <=1 level; cached 1/2; zero disabled;
            // uncached nonzero registration returns the interest passed onward.
            let mut expected=vec![];
            if max<=1 && i!=0 {
                if i>2 { expected.push("register".to_owned()); }
                if i<=2 || reg!=0 {
                    expected.push(format!("interest={}",if i<=2{i}else{reg}));expected.push("enabled".into());
                    if enable {expected.push("emit".into());}
                }
            }
            expected.push("cleanup".into());assert_eq!(actual,expected,"max={max} interest={i}");
        }}}}
    }
    #[test] fn corruption_and_unwind_paths() {
        for (i,stage_name,expected) in [
            (3,"register",vec!["register","cleanup"]),
            (2,"enabled",vec!["interest=2","enabled","cleanup"]),
            (1,"emit",vec!["interest=1","enabled","emit","cleanup"]),
        ] {let (ok,log)=run(0,i,2,true,1,stage_name);assert!(!ok);assert_eq!(log,expected);}
        let (ok,log)=run(0,1,2,true,0,"");assert!(!ok);assert_eq!(log,["interest=1","enabled","fieldset-zero","cleanup"]);
        // Malformed fieldset is unobserved when the event is disabled.
        assert_eq!(run(2,3,2,true,0,""),(true,vec!["cleanup".into()]));
        assert_eq!(run(0,1,2,false,0,""),(true,vec!["interest=1".into(),"enabled".into(),"cleanup".into()]));
        // Enable can change metadata: old zero fieldset must not be consumed.
        assert!(run(0,1,2,true,0,"rebind").0);
        // Cleanup panic propagates, without trying to clean up the value twice.
        let (ok,log)=run(2,0,0,false,0,"cleanup");assert!(!ok);assert_eq!(log,["cleanup"]);
        // Nonzero count need not equal one: only zero is rejected by the wrapper.
        assert!(run(0,2,2,true,usize::MAX,"").0);
    }
}
