// SPDX-License-Identifier: MIT
// Adapted from RE-012-node115-m-info-api-a/reader.rs (same seams and layout).
// Both cold_path calls are layout experiments, not measured branch frequencies.

#[repr(C)]
pub struct Input([usize; 7]);
#[repr(C)]
pub struct Row {
    expiry: [usize; 2],
    name: [usize; 3],
    rest: [usize; 3],
}
#[repr(C)]
pub struct Source {
    capacity: usize,
    data: *const Input,
    len: usize,
}
#[repr(C)]
pub struct Sink {
    len: *mut usize,
    written: usize,
    base: *mut Row,
}
#[cfg(not(test))]
mod seams {
    use super::*;
    extern "Rust" {
        #[link_name = "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error"]
        pub fn fail(align: usize, size: usize) -> !;
        fn lookup(map: *const u8, key: *const u8) -> *const Source;
        fn project(begin: *const Input, end: *const Input, out: &mut Sink);
    }
    #[inline(never)]
    pub unsafe fn get(map: *const u8, key: *const u8) -> *const Source {
        lookup(map, key)
    }
    #[inline(never)]
    pub unsafe fn fold(begin: *const Input, end: *const Input, out: &mut Sink) {
        project(begin, end, out)
    }
    extern "C" {
        #[link_name = "_rjem_malloc"]
        pub fn malloc(size: usize) -> *mut u8;
    }
    extern "C" {
        fn release(rows: *mut Rows);
    }
    #[inline(never)]
    pub unsafe fn cleanup(rows: &mut Rows) {
        release(rows)
    }
}
#[repr(C)]
pub struct Rows {
    capacity: usize,
    base: *mut Row,
    len: usize,
}
impl Drop for Rows {
    fn drop(&mut self) {
        unsafe { seams::cleanup(self) }
    }
}
impl Rows {
    fn empty() -> Self {
        Self {
            capacity: 0,
            base: std::ptr::NonNull::dangling().as_ptr(),
            len: 0,
        }
    }
}
/// Requires a live state and key, valid source slice and matching helper ABI.
#[no_mangle]
pub unsafe fn reader(state: *const u8, key: *const u8) -> Rows {
    let Some(src) = seams::get(state.add(0x46a8), key).as_ref() else {
        std::hint::cold_path();
        return Rows::empty();
    };
    let end = src.data.add(src.len);
    let bytes = src.len.wrapping_mul(64);
    let allocated = if bytes > isize::MAX as usize - 7 {
        Err(0)
    } else {
        std::hint::cold_path();
        if bytes == 0 {
            Ok(Rows::empty())
        } else {
            let mem = seams::malloc(bytes);
            if mem.is_null() {
                Err(8)
            } else {
                Ok(Rows {
                    capacity: src.len,
                    base: mem.cast(),
                    len: 0,
                })
            }
        }
    };
    let mut rows = match allocated {
        Ok(rows) => rows,
        Err(align) => seams::fail(align, bytes),
    };

    let base = rows.base;
    let len = &raw mut rows.len;
    let mut sink = std::mem::MaybeUninit::<Sink>::uninit();
    let s = sink.as_mut_ptr();
    (*s).base = base;
    (*s).len = len;
    (*s).written = 0;
    seams::fold(src.data, end, &mut *s);
    rows
}
