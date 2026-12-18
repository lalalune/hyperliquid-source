// SPDX-License-Identifier: MIT
#[path="helper.rs"] mod helper;
use helper::*;
use std::{cell::RefCell, panic::{catch_unwind, AssertUnwindSafe}};
thread_local! { static EVENTS: RefCell<Vec<(u8,usize,usize,u32)>> = const {RefCell::new(Vec::new())}; }
fn event(e:(u8,usize,usize,u32)) { EVENTS.with(|v|v.borrow_mut().push(e)); }
fn take()->Vec<(u8,usize,usize,u32)> { EVENTS.with(|v|std::mem::take(&mut *v.borrow_mut())) }
#[no_mangle] extern "C" fn storage_release(p:*mut u8,s:usize,f:u32) { event((0,p as usize,s,f)); }
#[no_mangle] unsafe fn nested_cleanup(p:*const usize) { event((1,p as usize,*p,0)); if *p==usize::MAX { panic!("nested"); } }
unsafe fn callback(p:*mut u8) { event((2,p as usize,0,0)); }
unsafe fn throws(p:*mut u8) { callback(p); panic!("callback"); }
unsafe fn mutate(p:*mut u8) { let m=p as *mut Metadata; (*m).size=7; (*m).align=32; }
unsafe fn mutate_throws(p:*mut u8) { mutate(p); panic!("mutated"); }
const SIZES:[usize;9]=[0,1,8,15,16,17,isize::MAX as usize,1usize<<63,usize::MAX];
#[test] fn all_byte_tags() {
    for tag in 0..=255usize {
        let m=Metadata{callback:None,size:7,align:8};
        let mut p=[0usize;8];p[0]=tag|0xa5a5_0000;
        p[1]=7;p[2]=&m as *const _ as usize;p[3]=9;p[4]=10;p[5]=11;p[6]=12;p[7]=13;
        if tag==3 { p[2]=50; }
        unsafe{parent_cleanup(p.as_ptr())};
        let expected=match tag {
            15=>vec![(1,p.as_ptr().wrapping_add(2) as usize,p[2],0)],
            21|27|29|30=>vec![(0,p[2],7,0)],31=>vec![(0,9,p[2],0)],
            34=>vec![(0,13,12,0),(0,10,11,0)],36..=255=>vec![(0,7,7,3)],_=>vec![]};
        assert_eq!(take(),expected,"tag {tag}");
    }
}
#[test] fn niche_boundaries_and_nested_unwind() {
    for q in (0..=65).chain([isize::MAX as usize,1usize<<63,usize::MAX]) {
        let m=Metadata{callback:None,size:1,align:1};
        let p=[3,0,q,9,&m as *const _ as usize,0,0,0];
        unsafe {parent_cleanup(p.as_ptr())};
        let expected=if q<38||q==49 {vec![(1,p.as_ptr().wrapping_add(2) as usize,q,0)]}
          else if q>50 {vec![(0,9,1,0)]} else {vec![]};assert_eq!(take(),expected);
    }
    let p=[15,0,usize::MAX];
    assert!(catch_unwind(||unsafe{parent_cleanup(p.as_ptr())}).is_err());
    assert_eq!(take(),vec![(1,p.as_ptr().wrapping_add(2) as usize,usize::MAX,0)]);
}
#[test] fn buffers_and_dual_order() {
    for size in SIZES {
        for tag in [21,27,29,30,31] {
            let mut p=[0;8];p[0]=tag;let k=if tag==31 {2}else{1};p[k]=size;p[k+1]=101;
            unsafe{parent_cleanup(p.as_ptr())};assert_eq!(take(),if size==0{vec![]}else{vec![(0,101,size,0)]});
        }
        for selector in [0,1,2,3,usize::MAX] { for second in SIZES {
            let p=[34,0,0,selector,202,second,size,101];unsafe{parent_cleanup(p.as_ptr())};
            let mut expected=vec![];
            if size>0&&size<=isize::MAX as usize {expected.push((0,101,size,0));}
            if selector!=0&&selector!=2&&second!=0 {expected.push((0,202,second,0));}
            assert_eq!(take(),expected);
        }}
    }
}
#[test] fn dynamic_paths() {
    for tag in [3,36,255] { for size in SIZES {for bit in 0..64 {for mode in 0..3 {
        let m=Metadata{callback:match mode {0=>None,1=>Some(callback),_=>Some(throws)},size,align:1usize<<bit};
        let p=if tag==3 {[3,0,51,101,&m as *const _ as usize,0,0,0]}
          else {[tag,101,&m as *const _ as usize,0,0,0,0,0]};
        let result=catch_unwind(||unsafe{parent_cleanup(p.as_ptr())});assert_eq!(result.is_err(),mode==2);
        let mut expected=vec![];if mode!=0 {expected.push((2,101,0,0));}
        if size!=0 {expected.push((0,101,size,if m.align<=16&&m.align<=size{0}else{bit}));}
        assert_eq!(take(),expected);
    }}}}
}
#[test] fn metadata_read_after_callback() {
    for tag in [3,36,255] { for unwinds in [false,true] {
        let mut m=Metadata{callback:Some(if unwinds {mutate_throws} else {mutate}),size:0,align:1};let addr=&mut m as *mut _ as usize;
        let p=if tag==3 {[3,0,51,addr,addr]}else{[tag,addr,addr,0,0]};
        assert_eq!(catch_unwind(AssertUnwindSafe(||unsafe{parent_cleanup(p.as_ptr())})).is_err(),unwinds);
        assert_eq!(take(),vec![(0,addr,7,5)]);
    }}
}
