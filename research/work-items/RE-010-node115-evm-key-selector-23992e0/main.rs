use std::collections::BTreeSet;
use std::hint::black_box;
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
use ext::{Error, Tokens, Dexes};
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Market { Perp(usize), Spot(usize) }
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum AdmissionKey { Dex(usize), Market(Market), Token(usize), Outcome, Explicit(bool) }
pub type Selection = BTreeSet<AdmissionKey>;
#[inline]
pub(crate) fn keys(token: usize, from: Option<usize>, to: Option<usize>) -> Selection {
    let endpoints = std::iter::once(from).chain(std::iter::once(to));
    std::iter::once(AdmissionKey::Token(token))
        .chain(endpoints.filter_map(|dex| dex.map(AdmissionKey::Dex)))
        .collect()
}
#[repr(C)]
pub struct Ctx { pad: [u64; 18], pub tokens: Tokens, pad2: [u64; 0xe3], pub dexes: Dexes, pad3: [u8; 0x42ac - 0x7d8], pub disabled: bool }
pub struct Evm { pub token: String, pub mid: String, pub dex: String }
#[inline]
fn check_len<'a>(s: &'a String) -> Result<(), Error<'a>> { if s.len() > 100 { return Err(Error::TooLong(s)); } Ok(()) }
#[inline(never)]
pub fn evm_keys<'a>(a: &'a Evm, ctx: &Ctx) -> Result<Selection, Error<'a>> {
    fn token<'a>(ctx: &Ctx, name: &String) -> Result<usize, Error<'a>> {
        if ctx.disabled { return Err(Error::Disabled); }
        ext::token_by_name(name, &ctx.tokens).ok_or_else(|| Error::UnknownToken(name.as_str().to_owned()))
    }
    let Ok(()) = check_len(&a.token) else { return Err(Error::TooLong(&a.token)); };
    let token = token(ctx, &a.token)?;
    let Ok(()) = check_len(&a.dex) else { return Err(Error::TooLong(&a.dex)); };
    let dex = ext::dex_by_name(&ctx.dexes, &a.dex)?;
    Ok(std::iter::once(AdmissionKey::Token(token)).chain(std::iter::once(dex).chain(None).filter_map(|d| d.map(AdmissionKey::Dex))).collect())

}
fn main() {
    let f: for<'a> fn(&'a Evm, &Ctx) -> Result<Selection, Error<'a>> = black_box(evm_keys);
    let e: &Evm = black_box(unsafe { &*(8 as *const Evm) });
    let c: &Ctx = black_box(unsafe { &*(8 as *const Ctx) });
    let _ = black_box(f(e, c));
    let _ = black_box(keys(black_box(1), black_box(None), black_box(Some(3))));
}
