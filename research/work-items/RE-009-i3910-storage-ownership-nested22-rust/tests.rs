// SPDX-License-Identifier: MIT
#[path="helper.rs"] mod helper;
use helper::{Metadata,CallbackTable,nested_drop};
use std::cell::RefCell;
#[derive(Debug,PartialEq,Eq)]
enum Event { Call(usize), Triple(usize,usize,usize), Free(usize,usize,u32) }
thread_local! { static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) }; }
fn push(e:Event) { EVENTS.with(|v|v.borrow_mut().push(e)); }
fn take()->Vec<Event> { EVENTS.with(|v|std::mem::take(&mut *v.borrow_mut())) }
#[no_mangle] extern "C" fn storage_release(p:*mut u8,s:usize,f:u32) { push(Event::Free(p as usize,s,f)); }
unsafe fn cb(p:*mut u8) { push(Event::Call(p as usize)); }
unsafe fn fail(p:*mut u8) { cb(p); panic!("synthetic dynamic unwind"); }
unsafe fn triple(p:*mut u8,a:usize,b:usize) { push(Event::Triple(p as usize,a,b)); }
unsafe fn triple_fail(p:*mut u8,a:usize,b:usize) { triple(p,a,b); panic!("synthetic triple unwind"); }
unsafe fn resize(p:*mut u8) { cb(p); let m=p.cast::<Metadata>(); (*m).size=7; (*m).align=32; }
#[test] fn inactive() {
    for mut tag in (0..=36).filter(|n|*n!=22 && *n!=23) {
        unsafe { nested_drop(&mut tag); } assert!(take().is_empty());
    }
}
#[test] fn tag22_callback_abi() {
    let mut null=[22,0]; unsafe { nested_drop(null.as_mut_ptr()); } assert!(take().is_empty());
    for mode in 0..2 {
        let table=CallbackTable{unread:[usize::MAX;4],callback:if mode==0 {triple} else {triple_fail}};
        for (a,b) in [(0,0),(1,2),(usize::MAX,1<<63)] {
            let mut input=[22,&table as *const _ as usize,a,b,0];
            let p=input.as_mut_ptr();
            let r=std::panic::catch_unwind(||unsafe { nested_drop(p) });
            assert_eq!(r.is_err(),mode==1);
            assert_eq!(take(),vec![Event::Triple(unsafe{p.add(4)} as usize,a,b)]);
        }
    }
}
#[test] fn signed_buffer() {
    let mut payload=0u8; let p=&mut payload as *mut _ as usize;
    for size in [0,1,16,(1usize<<63)-1,1<<63,usize::MAX] {
        let mut input=[23,size,p]; unsafe{nested_drop(input.as_mut_ptr());}
        assert_eq!(take(),if size>0 && size<(1usize<<63) {vec![Event::Free(p,size,0)]} else {vec![]});
    }
}
#[test] fn dynamic() {
    for tag in [37usize,49,usize::MAX] {
        for size in [0usize,1,7,8,15,16,17,31,32,33,usize::MAX] {
            for exp in 0..64 {
                for mode in 0..3 {
                    let align=1usize<<exp;
                    let m=Metadata{callback:match mode{0=>None,1=>Some(cb),_=>Some(fail)},size,align};
                    let mut payload=0u8;let p=&mut payload as *mut _ as usize;
                    let mut input=[tag,p,&m as *const _ as usize]; let ip=input.as_mut_ptr();
                    let r=std::panic::catch_unwind(||unsafe{nested_drop(ip)});
                    assert_eq!(r.is_err(),mode==2);
                    let mut want=vec![];
                    if mode!=0{want.push(Event::Call(p));}
                    if size!=0{want.push(Event::Free(p,size,if exp<=4 && size>=align{0}else{exp}));}
                    assert_eq!(take(),want,"tag={tag} size={size} exp={exp} mode={mode}");
                }
            }
        }
    }
}
#[test] fn metadata_after_callback() {
    let mut m=Metadata{callback:Some(resize),size:0,align:1};
    let p=&mut m as *mut _ as usize; let mut input=[37,p,p];
    unsafe{nested_drop(input.as_mut_ptr());}
    assert_eq!(take(),vec![Event::Call(p),Event::Free(p,7,5)]);
}
#[test] fn layout() {
    assert_eq!(std::mem::offset_of!(CallbackTable,callback),32);
    assert_eq!(std::mem::offset_of!(Metadata,size),8);
    assert_eq!(std::mem::offset_of!(Metadata,align),16);
}
