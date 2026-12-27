//! RE-011 #3918. Model of the scoped MessagePack signature projection. MIT.
//! Only object code is compared. External calls identify unresolved Rust ABI
//! boundaries. Tests replace those calls with independent recording functions.
use rmp_serde::encode::Error;
use ruint::aliases::{U256, U64};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Human {
    r: U256,
    s: U256,
    y_parity: Option<U64>,
    v: Option<U64>,
}
pub struct Sig {
    r: U256,
    s: U256,
    y_parity: bool,
}
#[repr(C)]
pub struct Writer<'a> {
    #[cfg(not(standard_vec))]
    out: &'a mut Output,
    #[cfg(standard_vec)]
    out: &'a mut Vec<u8>,
    depth: u16,
    human: bool,
    named: bool,
    mode: u8,
}
#[repr(C)]
struct Tuple<'a, 'w> {
    buf: Option<Vec<u8>>,
    se: &'a mut Writer<'w>,
    len: u32,
}
type R = Result<(), Error>;
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn human_impl(x: &Human, w: &mut Writer) -> R;
    safe fn wide_impl(t: &mut Tuple, x: &U256) -> R;
    safe fn narrow_impl(t: &mut Tuple, x: &U64) -> R;
    safe fn finish_impl(t: Tuple) -> R;
}
#[inline(never)]
fn human(x: &Human, w: &mut Writer) -> R {
    human_impl(x, w)
}
#[inline(never)]
fn wide(t: &mut Tuple, x: &U256) -> R {
    wide_impl(t, x)
}
#[inline(never)]
fn narrow(t: &mut Tuple, x: &U64) -> R {
    narrow_impl(t, x)
}
#[inline(never)]
fn finish(t: Tuple) -> R {
    finish_impl(t)
}
/// # Safety
/// Output follows the three-word Vec<u8> layout. Its pointer is exclusive,
/// valid for capacity bytes, with len initialized and len <= cap <= isize::MAX.
/// Successful growth returns valid new storage preserving initialized data.
/// Reserve either ensures space for the additional byte or does not return.
#[no_mangle]
pub unsafe fn signature(s: &Sig, w: &mut Writer) -> R {
    if w.human {
        let p = U64::from(s.y_parity as u64);
        human(
            &Human {
                r: s.r,
                s: s.s,
                y_parity: Some(p),
                v: Some(p),
            },
            w,
        )
    } else {
        let x = (s.r, s.s, U64::from(s.y_parity as u64));
        let buf = if w.mode == 2 {
            Some(Vec::new())
        } else {
            #[cfg(standard_vec)]
            {
                let out = &mut *w.out;
                out.try_reserve(1).map_err(|_| {
                    Error::InvalidValueWrite(rmp::encode::ValueWriteError::InvalidMarkerWrite(
                        std::io::ErrorKind::OutOfMemory.into(),
                    ))
                })?;
                out.extend_from_slice(&[0x93]);
            }
            #[cfg(not(standard_vec))]
            {
                let out = &mut *w.out;
                let len = out.len;
                if 1 > out.cap.wrapping_sub(len) {
                    let next = out.cap.wrapping_mul(2).max(8);
                    let result = grow(out.cap, out.ptr, next, 1, 1);
                    if result.err != 0 {
                        return Err(Error::InvalidValueWrite(
                            rmp::encode::ValueWriteError::InvalidMarkerWrite(
                                std::io::ErrorKind::OutOfMemory.into(),
                            ),
                        ));
                    }
                    // SAFETY: The success flag is set by the growth helper.
                    out.ptr = unsafe { result.ptr.assume_init() };
                    out.cap = next;
                }
                let len = out.len;
                if 1 > out.cap.wrapping_sub(len) {
                    reserve(out, len, 1, 1, 1)
                }
                // SAFETY: The initial capacity or successful growth supplies a slot.
                unsafe {
                    out.ptr.as_ptr().add(out.len).write(0x93);
                }
                out.len = out.len.wrapping_add(1);
            }
            None
        };
        let mut t = Tuple { buf, se: w, len: 3 };
        wide(&mut t, &x.0)?;
        wide(&mut t, &x.1)?;
        narrow(&mut t, &x.2)?;
        finish(t)
    }
}
fn main() {
    std::hint::black_box(signature as *const ());
}

#[repr(C)]
struct Output {
    cap: usize,
    ptr: std::ptr::NonNull<u8>,
    len: usize,
}
#[repr(C)]
struct Growth {
    err: u8,
    ptr: std::mem::MaybeUninit<std::ptr::NonNull<u8>>,
    size: std::mem::MaybeUninit<usize>,
}
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn grow_impl(
        cap: usize,
        ptr: std::ptr::NonNull<u8>,
        new: usize,
        align: usize,
        width: usize,
    ) -> Growth;
    safe fn reserve_impl(
        out: &mut Output,
        len: usize,
        additional: usize,
        align: usize,
        width: usize,
    );
}
#[inline(never)]
#[cold]
fn grow(cap: usize, ptr: std::ptr::NonNull<u8>, new: usize, align: usize, width: usize) -> Growth {
    grow_impl(cap, ptr, new, align, width)
}
#[inline(never)]
#[cold]
fn reserve(out: &mut Output, len: usize, additional: usize, align: usize, width: usize) {
    reserve_impl(out, len, additional, align, width)
}
// Keep the dynamic layout arguments in the two helper call interfaces.
#[cfg(not(standard_vec))]
#[no_mangle]
fn peer(out: &mut Output, new: usize, align: usize, width: usize) -> Growth {
    reserve(out, out.len, new, align, width);
    grow(out.cap, out.ptr, new, align, width)
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Sig, r) == 0 && offset_of!(Sig, s) == 32);
    assert!(offset_of!(Sig, y_parity) == 64);
    assert!(offset_of!(Writer, human) == 10 && offset_of!(Writer, mode) == 12);
    assert!(offset_of!(Human, r) == 32 && offset_of!(Human, s) == 64);
    assert!(offset_of!(Tuple, se) == 24 && offset_of!(Tuple, len) == 32);
    assert!(size_of::<Growth>() == 24 && offset_of!(Growth, ptr) == 8);
    assert!(size_of::<Output>() == 24 && offset_of!(Output, len) == 16);
};
