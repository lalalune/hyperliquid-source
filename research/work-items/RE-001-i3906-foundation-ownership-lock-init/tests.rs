// MIT. Only independently authored Rust executes; all target bytes are read statically.
include!("helper.rs");
mod mocks {
    use super::*;
    use std::sync::Mutex;
    pub static EVENTS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    pub static MODE: AtomicU32 = AtomicU32::new(0);
    #[export_name="once"]
    unsafe fn once_mock(state: *const AtomicU32, force: bool, ctx: *mut *mut Capture, table: *const Table, loc: *const Location) {
        assert!(force); assert_eq!((*loc).line,219); assert_eq!((*loc).column,20);
        assert_eq!(((*table).drop,(*table).size,(*table).align),(0,8,8));
        EVENTS.lock().unwrap().push("once".into());
        ((*table).by_mut)(ctx,std::ptr::null());
        (*state).store(0,Ordering::Release);
    }
    #[export_name="allocate"]
    unsafe fn allocate_mock(n:usize)->*mut u8 {
        EVENTS.lock().unwrap().push(format!("allocate:{n}"));
        if MODE.load(Ordering::Relaxed)==1 { return std::ptr::null_mut(); }
        std::alloc::alloc(std::alloc::Layout::from_size_align(n,1).unwrap())
    }
    #[export_name="allocation_error"]
    fn error_mock(a:usize,n:usize)->! { std::panic::panic_any((a,n)) }
    #[export_name="taken"]
    unsafe fn taken_mock(loc:*const Location)->! {
        assert_eq!(((*loc).line,(*loc).column),(219,49)); std::panic::panic_any("taken")
    }
    #[export_name="construct"]
    unsafe fn construct_mock(n:Name,loc:&Location)->Identity {
        assert_eq!((loc.file,loc.line,loc.column),("base/src/lazy_mutex.rs",35,29));
        assert_eq!(n.capacity,n.len);
        let bytes=std::slice::from_raw_parts(n.data,n.len).to_vec();
        EVENTS.lock().unwrap().push(format!("construct:{bytes:?}"));
        if n.len!=0 { std::alloc::dealloc(n.data,std::alloc::Layout::from_size_align(n.len,1).unwrap()); }
        if MODE.load(Ordering::Relaxed)==2 { panic!("constructor"); }
        Identity { words:[0x1234,0x5678,0x9abc,0xdef0],enabled:false }
    }
}
fn cell(state:u32)->Cell { Cell { value:MaybeUninit::new(Identity {words:[7;4],enabled:false}),state:AtomicU32::new(state) } }
#[test]
fn complete_paths() {
    use mocks::*;
    assert_eq!(std::mem::size_of::<Identity>(),40);
    assert_eq!(std::mem::offset_of!(Cell,state),40);
    assert_eq!(std::mem::size_of::<Capture>(),32);
    let mut c=cell(0);
    unsafe { initialize(&mut c,std::ptr::null(),usize::MAX); }
    assert!(EVENTS.lock().unwrap().is_empty());
    for state in [1,2,3,u32::MAX] {
        for name in [&b""[..],&b"clock\0\xff"[..],&[42;257][..]] {
            EVENTS.lock().unwrap().clear(); c=cell(state);
            unsafe { initialize(&mut c,name.as_ptr(),name.len()); }
            assert_eq!(c.state.load(Ordering::Relaxed),0);
            let v=unsafe { c.value.assume_init_ref() };
            assert_eq!(v.words,[0x1234,0x5678,0x9abc,0xdef0]);assert!(v.enabled);
            let e=EVENTS.lock().unwrap();assert_eq!(e[0],"once");
            assert_eq!(e.len(),if name.is_empty(){2}else{3});
        }
    }
    for len in [0,1,isize::MAX as usize,(isize::MAX as usize)+1,usize::MAX] {
        for null in [true,false] {
            MODE.store(1,Ordering::Relaxed);EVENTS.lock().unwrap().clear();c=cell(3);
            let ptr=if null {std::ptr::null()} else {b"x".as_ptr()};
            let mut cap=Capture{name:ptr,len,cell:&mut c,flag:std::ptr::null_mut()};let mut ctx=&mut cap as *mut Capture;
            let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||unsafe{consume(&mut ctx,std::ptr::null())}));
            assert!(cap.name.is_null());
            if null { assert_eq!(*result.unwrap_err().downcast::<&str>().unwrap(),"taken"); }
            else if len==0 { assert!(result.is_ok()); }
            else { assert_eq!(*result.unwrap_err().downcast::<(usize,usize)>().unwrap(),(if len>isize::MAX as usize{0}else{1},len)); }
            if null || len>isize::MAX as usize { assert!(EVENTS.lock().unwrap().is_empty()); }
        }
    }
    MODE.store(2,Ordering::Relaxed);c=cell(3);
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||unsafe{initialize(&mut c,b"abc".as_ptr(),3)})).is_err());
    assert_eq!(unsafe{c.value.assume_init_ref()}.words,[7;4]);assert_eq!(c.state.load(Ordering::Relaxed),3);
    MODE.store(0,Ordering::Relaxed);unsafe{initialize(&mut c,b"retry".as_ptr(),5)};
    assert!(unsafe{c.value.assume_init_ref()}.enabled);
    let mut cap=Capture{name:b"".as_ptr(),len:0,cell:&mut c,flag:std::ptr::null_mut()};let mut ctx=&mut cap as *mut Capture;
    unsafe{consume(&mut ctx,std::ptr::null())};
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||unsafe{consume(&mut ctx,std::ptr::null())})).is_err());
}
