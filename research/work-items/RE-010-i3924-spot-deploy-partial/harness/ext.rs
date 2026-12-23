use std::sync::LazyLock;
use std::alloc::{GlobalAlloc, Layout};
#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    N(u64) = 0x66,
    Mode = 0x91,
    Msg(&'static str) = 0xee,
    Token(u64) = 0xfa,
    Halted = 0x108,
    Range(u64) = 0x154,
    TooLong(usize) = 0x158,
    Class = 0x185,
    Other([u128; 6]) = 417,
}
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct User(pub [u8; 20]);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class { C0, C1, C2, C3, C4 }
pub struct Info { pub pad: [u64; 7], pub misc: [u8; 4], pub class: Class }
pub static DEFAULT: LazyLock<Info> = LazyLock::new(|| Info { pad: [0; 7], misc: [0; 4], class: Class::C2 });
pub struct Meta(pub [u64; 2]);
impl Meta {
    #[inline(never)]
    pub fn validate_token(&self, t: u64) -> Result<u64, ActionError> { if std::hint::black_box(t) > self.0[0] { Err(ActionError::Token(t)) } else { Ok(t) } }
}
#[inline(never)]
pub fn parse_share(s: &str) -> Result<u64, ActionError> { std::hint::black_box(s); Ok(std::hint::black_box(1)) }
#[repr(u8)]
pub enum LabelCheck { BadLen, Canonical, Upper, Ok }
#[inline(never)]
pub fn label_check(s: &str) -> LabelCheck { std::hint::black_box(s); std::hint::black_box(LabelCheck::Ok) }
extern "C" { fn malloc(n: usize) -> *mut u8; fn free(p: *mut u8); }
#[no_mangle]
#[inline(never)]
pub extern "C" fn sdallocx(p: *mut u8, _n: usize, _f: i32) { unsafe { free(p) } }
#[no_mangle]
#[inline(never)]
pub extern "C" fn mallocx(n: usize, _f: i32) -> *mut u8 { unsafe { malloc(n) } }
pub struct Je;
unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { mallocx(l.size(), if l.align() > 16 { l.align().trailing_zeros() as i32 } else { 0 }) }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { sdallocx(p, l.size(), if l.align() > 16 { l.align().trailing_zeros() as i32 } else { 0 }) }
}
