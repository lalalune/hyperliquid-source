// SPDX-License-Identifier: MIT
#[path = "helper.rs"] mod helper;
use helper::{Metadata, Wrapper, tagged_drop};
use std::cell::RefCell;
#[derive(Debug, PartialEq, Eq)]
enum Event { Callback(usize), Release(usize, usize, u32) }
thread_local! { static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) }; }
#[no_mangle]
extern "C" fn storage_release(p: *mut u8, n: usize, flags: u32) {
    EVENTS.with(|v| v.borrow_mut().push(Event::Release(p as usize,n,flags)));
}
unsafe fn callback(p: *mut u8) {
    EVENTS.with(|v| v.borrow_mut().push(Event::Callback(p as usize)));
}
unsafe fn throwing(p: *mut u8) { callback(p); panic!("synthetic callback unwind"); }
unsafe fn resize(p: *mut u8) {
    callback(p);
    let m = p.cast::<Metadata>();
    (*m).size = 7; (*m).align = 32;
}
fn take() -> Vec<Event> { EVENTS.with(|v| std::mem::take(&mut *v.borrow_mut())) }
#[test]
fn inactive_words_do_not_dereference_payload() {
    for base in [0usize, 256, 1<<32, 1<<63, usize::MAX-3] {
        for tag in [0,2,3] { unsafe { tagged_drop(&(base|tag)); } assert!(take().is_empty()); }
    }
}
#[test]
fn all_cleanup_paths_and_boundaries() {
    // Expected flags computed as a power-of-two exponent, independently of
    // the implementation's trailing-zero expression.
    for size in [0usize,1,7,8,15,16,17,31,32,33,usize::MAX] {
        for exponent in 0..64 {
            let align = 1usize << exponent;
            for mode in 0..3 {
                let mut payload = 0u8;
                let ptr = &mut payload as *mut u8;
                let metadata = Metadata { callback: match mode {0=>None,1=>Some(callback),_=>Some(throwing)}, size, align };
                let mut wrapper = Wrapper { payload:ptr, metadata:&metadata, unread:usize::MAX };
                let word = (&mut wrapper as *mut Wrapper as usize)+1;
                let result = std::panic::catch_unwind(|| unsafe { tagged_drop(&word); });
                assert_eq!(result.is_err(),mode==2);
                let mut expected=Vec::new();
                if mode!=0 { expected.push(Event::Callback(ptr as usize)); }
                if size!=0 { expected.push(Event::Release(ptr as usize,size,if exponent<=4 && size>=align {0} else {exponent})); }
                expected.push(Event::Release(word-1,24,0));
                assert_eq!(take(),expected,"size={size}, exponent={exponent}, mode={mode}");
            }
        }
    }
}
#[test]
fn metadata_is_read_after_callback() {
    let mut metadata=Metadata{callback:Some(resize),size:0,align:1};
    let ptr=(&mut metadata as *mut Metadata).cast();
    let mut wrapper=Wrapper{payload:ptr,metadata:&raw const metadata,unread:0};
    let word=(&mut wrapper as *mut Wrapper as usize)+1;
    unsafe { tagged_drop(&word); }
    assert_eq!(take(),vec![Event::Callback(ptr as usize),Event::Release(ptr as usize,7,5),Event::Release(word-1,24,0)]);
}
#[test]
fn abi_layout() {
    assert_eq!(std::mem::size_of::<Wrapper>(),24);
    assert_eq!(std::mem::offset_of!(Wrapper,metadata),8);
    assert_eq!(std::mem::offset_of!(Wrapper,unread),16);
    assert_eq!(std::mem::offset_of!(Metadata,size),8);
    assert_eq!(std::mem::offset_of!(Metadata,align),16);
}
