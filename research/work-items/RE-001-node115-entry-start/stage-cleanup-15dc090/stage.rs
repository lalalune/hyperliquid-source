use core::num::NonZeroUsize;
#[repr(C)]
pub struct Meta {
    drop: Option<unsafe extern "C-unwind" fn(usize)>,
    size: usize,
    align: NonZeroUsize,
}
extern "C" {
    fn release(p: usize, size: usize, flags: u32);
}
#[no_mangle]
pub unsafe fn reclaim(p: usize, m: &Meta) {
    if m.size != 0 {
        let a = m.align.get();
        let flags = if a > 16 || a > m.size {
            a.trailing_zeros()
        } else {
            0
        };
        release(p, m.size, flags);
    }
}
#[repr(C)]
pub struct Stage {
    tag: u32,
    first: usize,
    second: usize,
    third: usize,
}
extern "C" {
    fn release_zero(p: usize, size: usize, flags: u32);
}
#[inline(never)]
unsafe fn zero(p: usize, m: &Meta) {
    if m.size != 0 {
        let a = m.align.get();
        let flags = if a > 16 || a > m.size {
            a.trailing_zeros()
        } else {
            0
        };
        release_zero(p, m.size, flags);
    }
}
extern "C" {
    fn release_one(p: usize, size: usize, flags: u32);
}
#[inline(never)]
unsafe fn one(p: usize, m: &Meta) {
    if m.size != 0 {
        let a = m.align.get();
        let flags = if a > 16 || a > m.size {
            a.trailing_zeros()
        } else {
            0
        };
        release_one(p, m.size, flags);
    }
}

struct Allocation<const K: u8>(usize, &'static Meta);
impl<const K: u8> Drop for Allocation<K> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if K == 0 {
                zero(self.0, self.1)
            } else {
                one(self.0, self.1)
            }
        }
    }
}
unsafe fn dispose<const K: u8>(p: usize, v: usize) {
    let m = &*(v as *const Meta);
    let guard = Allocation::<K>(p, m);
    if let Some(drop) = m.drop {
        drop(p);
    }
    core::mem::forget(guard);
    reclaim(p, m)
}
#[no_mangle]
pub unsafe fn dispose_stage(s: *mut Stage) {
    if (*s).tag == 0 {
        dispose::<0>((*s).first, (*s).second)
    } else if (*s).tag == 1 && (*s).first != 0 && (*s).second != 0 {
        dispose::<1>((*s).second, (*s).third)
    }
}
#[no_mangle]
pub static CLEANUPS: [unsafe fn(usize, &Meta); 2] = [zero, one];
