use std::alloc::{GlobalAlloc, Layout};
use std::collections::BTreeSet;
use std::hint::black_box;
use std::mem::ManuallyDrop;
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

// 1. 0x4dffb70 (197 B): BTreeSet<[u8; 20]>::contains on field at +0x20
#[repr(C)]
pub struct SetHolder {
    pub pad: [u64; 4],
    pub set: BTreeSet<[u8; 20]>,
}

#[inline(never)]
#[no_mangle]
pub fn contains_4dffb70(h: &SetHolder, k: &[u8; 20]) -> bool {
    h.set.contains(k)
}

// 2. 0x5a722f0 (102 B): init 12-byte stack temp, pack 5 pointers, call helper on &mut self.f108
#[repr(C)]
pub struct Sub108([u8; 0x40]);

impl Sub108 {
    #[inline(never)]
    fn run(&mut self, args: &mut CallArgs<'_>) {
        black_box((self, args));
    }
}

#[repr(C)]
pub struct BigState {
    pub pad0: [u8; 0x108],
    pub f108: Sub108,
    pub f148: [u8; 0x20],
    pub f168: [u8; 0x20],
    pub f188: [u8; 0x20],
}

#[repr(C)]
struct CallArgs<'a> {
    tmp: &'a mut [u32; 3],
    arg2: *mut u8,
    f188: &'a mut [u8; 0x20],
    f148: &'a mut [u8; 0x20],
    f168: &'a mut [u8; 0x20],
}

#[inline(never)]
#[no_mangle]
pub fn call_5a722f0(s: &mut BigState, arg2: *mut u8) {
    let mut tmp = unsafe { extcrate::ext_init_12() };
    s.f108.run(&mut CallArgs {
        tmp: &mut tmp,
        arg2,
        f188: &mut s.f188,
        f148: &mut s.f148,
        f168: &mut s.f168,
    });
}

// 3. 0x5a47350 (97 B): 2-level coroutine drop at +0xf70 / +0xf6a / +0xf69
#[inline(never)]
fn drop_5a55a90(p: *mut u8) {
    black_box(1usize);
    unsafe { extcrate::ext_drop(p); }
}

#[inline(never)]
fn drop_5a3ef40(p: *mut u8) {
    black_box(2usize);
    unsafe { extcrate::ext_drop(p); }
}

struct FlagReset(*mut u8);

impl Drop for FlagReset {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { *self.0 = 0; }
    }
}

#[repr(C)]
pub struct Coro97 {
    pub buf: [u8; 0xf69],
    pub flag: u8,
    pub inner: u8,
    pub pad: [u8; 5],
    pub outer: u8,
}

#[inline(never)]
#[no_mangle]
pub unsafe fn drop_5a47350(p: *mut Coro97) {
    match (*p).outer {
        0 => drop_5a55a90((p as *mut u8).add(0x10)),
        3 => match (*p).inner {
            0 => drop_5a55a90((p as *mut u8).add(0x4f8)),
            3 => {
                let _g = FlagReset(&mut (*p).flag);
                drop_5a3ef40((p as *mut u8).add(0x9f8));
            }
            _ => {}
        },
        _ => {}
    }
}

// 4. 0x5a3a2c0 (158 B): coroutine drop at +0xcfc (+0x150, +0x80, String@+0x118)
#[inline(never)]
fn drop_5a41550(p: *mut u8) {
    black_box(3usize);
    unsafe { extcrate::ext_drop(p); }
}

#[inline(never)]
fn drop_5a50650(p: *mut u8) {
    black_box(4usize);
    unsafe { extcrate::ext_drop(p); }
}

#[inline(never)]
fn drop_5a505e0(p: *mut u8) {
    black_box(5usize);
    unsafe { extcrate::ext_drop(p); }
}

struct UnwindDrop80(*mut u8);

impl Drop for UnwindDrop80 {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { drop_5a505e0(self.0.add(0x80)); }
    }
}

struct DropStrGuard(*mut String);

impl Drop for DropStrGuard {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { std::ptr::drop_in_place(self.0); }
    }
}

#[repr(C)]
pub struct Coro158 {
    pub pad0: [u8; 0x80],
    pub sub_tag: u32,
    pub pad1: [u8; 0x94],
    pub s: ManuallyDrop<String>,
    pub pad2: [u8; 0x20],
    pub sub150: [u8; 0xba0],
    pub pad3: [u8; 0xc],
    pub tag: u8,
}

#[inline(never)]
#[no_mangle]
pub unsafe fn drop_5a3a2c0(p: *mut Coro158) {
    if (*p).tag == 3 {
        let base = p as *mut u8;
        {
            let _ug = UnwindDrop80(base);
            drop_5a41550(base.add(0x150));
            std::mem::forget(_ug);
        }
        let _sg = DropStrGuard(&mut *(*p).s as *mut String);
        if (*p).sub_tag != 2 {
            drop_5a50650(base.add(0x80));
        }
    }
}

// 5. 0x26d4280 (246 B, 0 relocs): insertion_sort_shift_left on (u64, &(i32, u32, u32))
#[repr(C)]
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Triplet(pub i32, pub u32, pub u32);

#[inline(never)]
#[no_mangle]
pub fn trigger_sort_26d4280(s: &mut [(u64, &Triplet)]) {
    s.sort_by(|a, b| a.1.cmp(b.1));
}

// 6. 0x5b2b500 (223 B): verify_two_arcs -> Result<PairArc, VerifyErr46>
#[repr(u8)]
pub enum VerifyErr46 {
    E00([u64; 8]), E01, E02, E03, E04, E05, E06, E07, E08, E09,
    E0a, E0b, E0c, E0d, E0e, E0f, E10, E11, E12, E13,
    E14, E15, E16, E17, E18, E19, E1a, E1b, E1c, E1d,
    E1e, E1f, E20, E21, E22, E23, E24, E25, E26, E27,
    E28, E29, E2a, E2b, E2c, E2d,
}

#[repr(C)]
pub struct PairArc {
    pub a: Arc<extcrate::ExtA>,
    pub b: Arc<extcrate::ExtB>,
}

#[inline(never)]
fn verify_4fadcc0(p: &PairArc, ctx: *const u8) -> Result<(), VerifyErr46> {
    unsafe { extcrate::ext_drop(p as *const PairArc as *mut u8); }
    black_box((p, ctx));
    if black_box(false) { Err(VerifyErr46::E01) } else { Ok(()) }
}

#[inline(never)]
#[no_mangle]
pub fn wrap_5b2b500(a: Arc<extcrate::ExtA>, b: Arc<extcrate::ExtB>, ctx: *const u8) -> Result<PairArc, VerifyErr46> {
    let p = PairArc { a, b };
    verify_4fadcc0(&p, ctx)?;
    Ok(p)
}

// 7. 0x5b2d510 (312 B, 0 relocs): Vec<Rec32>::dedup_by keep-last (20-byte key, 32-byte record)
#[repr(C)]
#[derive(Copy, Clone)]
pub struct Rec32 {
    pub key: [u8; 20],
    pub val: [u8; 12],
}

#[inline(never)]
#[no_mangle]
pub fn trigger_dedup_32(v: &mut Vec<Rec32>) {
    v.dedup_by(|later, kept| {
        if later.key == kept.key {
            std::mem::swap(later, kept);
            true
        } else {
            false
        }
    });
}

// 8. 0x5b2d310 (510 B, 0 relocs): Vec<Rec62>::dedup_by keep-last (20-byte key, 62-byte record)
#[repr(C)]
#[derive(Copy, Clone)]
pub struct Rec62 {
    pub key: [u8; 20],
    pub val: [u8; 42],
}

#[inline(never)]
#[no_mangle]
pub fn trigger_dedup_62(v: &mut Vec<Rec62>) {
    v.dedup_by(|later, kept| {
        if later.key == kept.key {
            std::mem::swap(later, kept);
            true
        } else {
            false
        }
    });
}

fn main() {
    black_box((
        contains_4dffb70 as *const (),
        call_5a722f0 as *const (),
        drop_5a47350 as *const (),
        drop_5a3a2c0 as *const (),
        trigger_sort_26d4280 as *const (),
        wrap_5b2b500 as *const (),
        trigger_dedup_32 as *const (),
        trigger_dedup_62 as *const (),
        extcrate::drop_ext_arcs as *const (),
    ));
}
