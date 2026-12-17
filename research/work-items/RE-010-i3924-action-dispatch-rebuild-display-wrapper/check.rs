extern crate probe;
use probe::{CoreReply, Name, Reply, display_wrapper};
use std::{alloc::{alloc, dealloc, Layout}, cell::RefCell, mem::MaybeUninit, ptr};
#[derive(Default)]
struct Trace { allocations: Vec<usize>, calls: usize, status: u16, key: [u8;20], state: usize, bytes: Vec<u8> }
thread_local! { static TRACE: RefCell<Trace> = RefCell::new(Trace::default()); }
#[unsafe(no_mangle)]
extern "C" fn name_allocate(n: usize) -> *mut u8 {
    TRACE.with(|t| t.borrow_mut().allocations.push(n));
    unsafe { alloc(Layout::from_size_align(n,1).unwrap()) }
}
#[unsafe(no_mangle)]
extern "C" fn name_allocation_failed(_: usize, _: usize) -> ! { std::process::abort() }
#[unsafe(no_mangle)]
unsafe extern "C" fn display_core(out: *mut CoreReply, state: *mut u8, key: *const [u8;20], name: *mut Name) {
    unsafe {
        let n = &*name;
        assert_eq!(n.capacity,n.length);
        if n.length == 0 { assert_eq!(n.data as usize,1); }
        TRACE.with(|t| {
            let mut t=t.borrow_mut(); t.calls+=1; t.key=*key; t.state=state as usize;
            t.bytes=std::slice::from_raw_parts(n.data,n.length).to_vec();
            out.cast::<u8>().write_bytes(0x5a,112);
            out.cast::<u16>().write(t.status);
        });
        if n.length != 0 { dealloc(n.data,Layout::from_size_align(n.length,1).unwrap()); }
    }
}
#[test]
fn boundary_clone_forwarding_and_partial_reply_writes() {
    assert_eq!(size_of::<Name>(),24);
    assert_eq!(size_of::<CoreReply>(),112);
    assert_eq!(align_of::<CoreReply>(),16);
    assert_eq!(size_of::<Reply>(),128);
    assert_eq!(std::mem::offset_of!(Reply,payload),16);
    let key=[0x23;20]; let mut state=0u8;
    // Status injection checks the wrapper alone; this helper is NOT a recovered core.
    for length in 0..=102 {
        for status in [0x1a2u16,0xe2,0xe3,0xe4] {
            let bytes=vec![b'x';length];
            let name=Name {capacity:length,data:bytes.as_ptr().cast_mut(),length};
            TRACE.with(|t| *t.borrow_mut()=Trace{status,..Trace::default()});
            let mut output=MaybeUninit::<Reply>::uninit();
            unsafe {
                output.as_mut_ptr().cast::<u8>().write_bytes(0xa5,128);
                let returned=display_wrapper(output.as_mut_ptr(),&name,&key,&mut state);
                assert_eq!(returned,output.as_mut_ptr());
                let raw=std::slice::from_raw_parts(output.as_ptr().cast::<u8>(),128);
                let mut expected=[0xa5u8;128];
                if length>=101 {
                    expected[0]=15;
                    expected[16..18].copy_from_slice(&0x158u16.to_le_bytes());
                    expected[24..32].copy_from_slice(&((&name as *const Name) as usize).to_le_bytes());
                } else if status==0x1a2 { expected[0]=14; }
                else {
                    expected[0]=15; expected[16..].fill(0x5a);
                    expected[16..18].copy_from_slice(&status.to_le_bytes());
                }
                assert_eq!(raw,expected,"length={length} status={status:x}");
            }
            TRACE.with(|t| {
                let t=t.borrow();
                assert_eq!(t.calls,usize::from(length<101));
                assert_eq!(t.allocations,if (1..101).contains(&length) {vec![length]} else {vec![]});
                if length<101 { assert_eq!(t.key,key);assert_eq!(t.state,ptr::addr_of_mut!(state) as usize);assert_eq!(t.bytes,bytes); }
            });
            assert_eq!(bytes,vec![b'x';length]);
        }
    }
    // Rejection must not dereference the input-data pointer or attempt an allocation.
    let bad=Name{capacity:0,data:ptr::null_mut(),length:usize::MAX};
    let mut output=MaybeUninit::<Reply>::uninit();
    TRACE.with(|t| *t.borrow_mut()=Trace::default());
    unsafe {
        display_wrapper(output.as_mut_ptr(),&bad,&key,&mut state);
        assert_eq!(output.as_ptr().cast::<u8>().read(),15);
        assert_eq!(output.as_ptr().cast::<u8>().add(16).cast::<u16>().read(),0x158);
    }
    TRACE.with(|t| {let t=t.borrow();assert_eq!(t.calls,0);assert!(t.allocations.is_empty());});
}
