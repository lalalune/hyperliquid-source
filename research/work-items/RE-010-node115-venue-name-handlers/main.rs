// RE-010 #3924. Model of the venue name handler in three #115 router copies (0x59f6fa0, 0x59f7180,
// 0x2668210). Names and value types are a model; only layout, control flow, calls and the three
// message literals are evidenced by the node bytes. The validator is an external (GOT) function.
use std::hint::black_box;
use std::marker::PhantomData;
// Minimal model of the tikv-jemallocator 0.6.0 GlobalAlloc logic (MIT), so the rebuild needs no
// registry crate; the extern functions are the jemalloc prefixed symbols.
mod je {
    use std::alloc::GlobalAlloc;
    use std::alloc::Layout;
    use std::ffi::c_int;
    use std::ffi::c_void;
    extern {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut c_void;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: c_int) -> *mut c_void;
        #[link_name = "_rjem_calloc"]
        fn calloc(n: usize, size: usize) -> *mut c_void;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut c_void, size: usize, flags: c_int);
        #[link_name = "_rjem_realloc"]
        fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
        #[link_name = "_rjem_rallocx"]
        fn rallocx(ptr: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    }
    const ALIGNOF_MAX_ALIGN_T: usize = 16;
    fn layout_to_flags(align: usize, size: usize) -> c_int {
        if align <= ALIGNOF_MAX_ALIGN_T && align <= size {
            0
        } else {
            align.trailing_zeros() as c_int
        }
    }
    pub struct Jemalloc;
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if layout.size() == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), layout.size());
            let ptr = if flags == 0 {
                malloc(layout.size())
            } else {
                mallocx(layout.size(), flags)
            };
            ptr as *mut u8
        }
        #[inline]
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            if layout.size() == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), layout.size());
            let ptr = if flags == 0 {
                calloc(1, layout.size())
            } else {
                mallocx(layout.size(), flags | 0x40)
            };
            ptr as *mut u8
        }
        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if ptr.is_null() || layout.size() == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), layout.size());
            sdallocx(ptr as *mut c_void, layout.size(), flags)
        }
        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            if layout.size() == 0 || new_size == 0 {
                core::hint::unreachable_unchecked();
            }
            let flags = layout_to_flags(layout.align(), new_size);
            let ptr = if flags == 0 {
                realloc(ptr as *mut c_void, new_size)
            } else {
                rallocx(ptr as *mut c_void, new_size, flags)
            };
            ptr as *mut u8
        }
    }
}
#[global_allocator]
static GLOBAL: je::Jemalloc = je::Jemalloc;
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Json(Box<usize>) = 0xc2,
    TooLong = 0x158,
    Invalid(&'static str) = 0x191,
    Other([u128; 6]) = 417,
}
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1, A2 = 2, A3 = 3, A4 = 4, A5 = 5, A6 = 6, A7 = 7, A8 = 8, A9 = 9, A10 = 10, A11 = 11, A12 = 12, A13 = 13,
    Unit = 14,
}
pub type ActionResultWrap = Result<Success, ActionError>;
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
/// State marker per router copy: each #115 copy calls its own monomorphs of the two callees.
pub trait State { const K: u8; }
pub struct TimedA;
pub struct TimedB;
pub struct Direct;
impl State for TimedA { const K: u8 = 1; }
impl State for TimedB { const K: u8 = 2; }
impl State for Direct { const K: u8 = 3; }
pub struct Exchange<S>(pub [u64; 64], PhantomData<S>);
pub struct Args { pub name: Option<String> }
#[repr(u8)]
pub enum VenueCheck { BadLength = 0, Canonical = 1, NotLower = 2, Ok = 3 }
extern "Rust" {
    fn check_venue_name(name: &str) -> VenueCheck;
}
#[inline(never)]
fn deactivate<S: State>(ex: &mut Exchange<S>, mut user: User) -> Result<(), ActionError> {
    user.0[0] = S::K;
    black_box((ex, &mut user));
    black_box(Ok(()))
}
#[inline(never)]
fn register<S: State>(ex: &mut Exchange<S>, mut user: User, name: String) -> Result<(), ActionError> {
    user.0[0] = S::K;
    black_box((ex, &mut user, name));
    black_box(Ok(()))
}
/// Copy 0x59f6fa0, reached from the timed router 0x55f99b0.
#[inline(never)]
pub fn venue_name_handler_a(a: &Args, user: User, ex: &mut Exchange<TimedA>) -> ActionResultWrap {
    perform(a, user, ex)
}
/// Copy 0x59f7180, reached from the timed router 0x55faa80.
#[inline(never)]
pub fn venue_name_handler_b(a: &Args, user: User, ex: &mut Exchange<TimedB>) -> ActionResultWrap {
    perform(a, user, ex)
}
/// Copy 0x2668210, reached from the direct router 0x2bdbaa0.
#[inline(never)]
pub fn venue_name_handler_c(a: &Args, user: User, ex: &mut Exchange<Direct>) -> ActionResultWrap {
    perform(a, user, ex)
}
#[inline(always)]
fn perform<S: State>(a: &Args, user: User, ex: &mut Exchange<S>) -> ActionResultWrap {
    match &a.name {
        None => deactivate(ex, user)?,
        Some(n) => {
            let s = n.as_str();
            let mut name = String::with_capacity(n.len());
            name.push_str(s);
            // One Result local: Ok(name) is written first and Err(TooLong) overwrites it after the drop, so
            // the 0x158 error keeps the freed clone header as stale payload bytes, as in the node.
            let too_long = name.len().min(101) == 101;
            let mut r: Result<String, ActionError> = Ok(name);
            if too_long { r = Err(ActionError::TooLong); }
            let name = r?;
            match unsafe { check_venue_name(&name) } {
                VenueCheck::BadLength => return Err(ActionError::Invalid("venue name must be between 2 and 4 characters long")),
                VenueCheck::Canonical => return Err(ActionError::Invalid("venue name cannot use canonical name")),
                VenueCheck::NotLower => return Err(ActionError::Invalid("venue name only accepts lower case characters")),
                VenueCheck::Ok => {}
            }
            register(ex, user, name)?
        }
    }
    Ok(Success::Unit)
}

fn main() {
    let mut ea: Box<Exchange<TimedA>> = Box::new(Exchange([0; 64], PhantomData));
    let mut eb: Box<Exchange<TimedB>> = Box::new(Exchange([0; 64], PhantomData));
    let mut ec: Box<Exchange<Direct>> = Box::new(Exchange([0; 64], PhantomData));
    let fa: fn(&Args, User, &mut Exchange<TimedA>) -> ActionResultWrap = black_box(venue_name_handler_a);
    let fb: fn(&Args, User, &mut Exchange<TimedB>) -> ActionResultWrap = black_box(venue_name_handler_b);
    let fc: fn(&Args, User, &mut Exchange<Direct>) -> ActionResultWrap = black_box(venue_name_handler_c);
    let _ = black_box(fa(&Args { name: black_box(None) }, User([0; 20]), &mut ea));
    let _ = black_box(fb(&Args { name: black_box(None) }, User([0; 20]), &mut eb));
    let _ = black_box(fc(&Args { name: black_box(None) }, User([0; 20]), &mut ec));
    let _ = black_box(deactivate(&mut ea, User([1; 20])));
    let _ = black_box(deactivate(&mut eb, User([1; 20])));
    let _ = black_box(deactivate(&mut ec, User([1; 20])));
    let _ = black_box(register(&mut ea, User([1; 20]), String::new()));
    let _ = black_box(register(&mut eb, User([1; 20]), String::new()));
    let _ = black_box(register(&mut ec, User([1; 20]), String::new()));
}
