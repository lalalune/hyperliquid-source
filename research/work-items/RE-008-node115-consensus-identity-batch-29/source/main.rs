use std::alloc::{GlobalAlloc, Layout};
use std::fmt::{self, Debug, Write};
use std::hint::black_box;
use std::ptr::NonNull;
use std::sync::Arc;

struct SizedAlloc;

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn align_flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for SizedAlloc {
    #[inline(always)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match align_flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            flags => _rjem_mallocx(layout.size(), flags),
        }
    }

    #[inline(always)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), align_flags(&layout))
    }
}

#[global_allocator]
static ALLOC: SizedAlloc = SizedAlloc;

// 0x5a8ddb0 (57 B): Arc<ArcStrInner>::drop_slow
pub struct ArcStrInner {
    pub s: String,
    pub tail: [u64; 2],
}

// 0x5a8d420 (109 B): Arc<DropInner>::drop_slow
#[repr(align(128))]
pub struct DropInner {
    pub bytes: [u8; 0x180],
}

impl Drop for DropInner {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { extcrate::ext_may_unwind(self.bytes.as_mut_ptr()) }
    }
}

// 0x5a8b480 (130 B): Arc<TwoFieldDrop>::drop_slow
pub struct FieldB(pub [u8; 0x2b0]);

impl Drop for FieldB {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { extcrate::ext_may_unwind(self.0.as_mut_ptr()) }
    }
}

#[repr(C)]
pub struct TwoFieldDrop {
    pub a: extcrate::FieldA,
    pub b: FieldB,
}

// 0x5a8d060 (240 B): Arc<ArcVec168Inner>::drop_slow
pub struct DropBody158(pub [u8; 0x158]);

impl Drop for DropBody158 {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { extcrate::ext_may_unwind(self.0.as_mut_ptr()) }
    }
}

#[repr(C)]
pub struct Elem168 {
    pub head: [u64; 2],
    pub body: DropBody158,
}

#[repr(C)]
pub struct ArcVec168Inner {
    pub v: Vec<Elem168>,
    pub tail: [u64; 4],
}

// 0x582a020 & 0x582a0a0 (120 B each): bounded 10,000-byte Debug wrapper
struct TruncWriter<'a, 'b> {
    f: &'a mut fmt::Formatter<'b>,
    remaining: usize,
}

impl Write for TruncWriter<'_, '_> {
    #[inline(never)]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.remaining == 0 {
            return Ok(());
        }
        let n = s.len().min(self.remaining);
        self.remaining -= n;
        self.f.write_str(&s[..n])
    }
}

pub struct TruncDbg<T>(pub T);

impl<T: Debug> Debug for TruncDbg<T> {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut w = TruncWriter { f, remaining: 10_000 };
        write!(&mut w, "{:?}", self.0)?;
        if w.remaining == 0 {
            w.f.write_str("[...]")
        } else {
            Ok(())
        }
    }
}

pub struct InnerDbg1(pub u64);

impl Debug for InnerDbg1 {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a:{}", self.0)
    }
}

pub struct InnerDbg2(pub u64);

impl Debug for InnerDbg2 {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "b:{}", self.0)
    }
}

// 0x5a41b00 (41 B): drop_in_place<Drop41Struct>
#[repr(C)]
pub struct TaskVtable {
    pub drop_fn: unsafe fn(*mut TaskHeader),
}

#[repr(C)]
pub struct TaskHeader {
    pub vtable: &'static TaskVtable,
}

pub struct TaskRef(pub Option<NonNull<TaskHeader>>);

impl Drop for TaskRef {
    #[inline(always)]
    fn drop(&mut self) {
        if let Some(p) = self.0 {
            unsafe { ((*p.as_ptr()).vtable.drop_fn)(p.as_ptr()) }
        }
    }
}

#[repr(C)]
pub struct Drop41Struct {
    pub s: String,
    pub pad: [u64; 5],
    pub task: TaskRef,
}

#[no_mangle]
pub fn keep_arc_unit(a: Arc<()>) {
    drop(a);
}

#[no_mangle]
pub fn keep_arc_str(a: Arc<ArcStrInner>) {
    drop(a);
}

#[no_mangle]
pub fn keep_arc_drop_inner(a: Arc<DropInner>) {
    drop(a);
}

#[no_mangle]
pub fn keep_arc_two_field(a: Arc<TwoFieldDrop>) {
    drop(a);
}

#[no_mangle]
pub fn keep_arc_vec168(a: Arc<ArcVec168Inner>) {
    drop(a);
}

#[no_mangle]
pub fn keep_drop_41(x: *mut Drop41Struct) {
    unsafe { std::ptr::drop_in_place(x) }
}

fn main() {
    black_box((
        keep_arc_unit as *const (),
        keep_arc_str as *const (),
        keep_arc_drop_inner as *const (),
        keep_arc_two_field as *const (),
        keep_arc_vec168 as *const (),
        keep_drop_41 as *const (),
        <TruncDbg<InnerDbg1> as Debug>::fmt
            as fn(&TruncDbg<InnerDbg1>, &mut fmt::Formatter<'_>) -> fmt::Result,
        <TruncDbg<InnerDbg2> as Debug>::fmt
            as fn(&TruncDbg<InnerDbg2>, &mut fmt::Formatter<'_>) -> fmt::Result,
        node::drop_188 as *const (),
        std::ptr::drop_in_place::<node::Drop188Struct> as unsafe fn(*mut node::Drop188Struct),
    ));
}
