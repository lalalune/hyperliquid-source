// SPDX-License-Identifier: MIT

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
        return Rows::empty();
    };
    let end = src.data.add(src.len);
    let bytes = src.len.wrapping_mul(64);
    if bytes > isize::MAX as usize - 7 {
        seams::fail(0, bytes)
    }
    let mut rows = if bytes == 0 {
        Rows::empty()
    } else {
        let mem = seams::malloc(bytes);
        if mem.is_null() {
            seams::fail(8, bytes)
        }
        Rows {
            capacity: src.len,
            base: mem.cast(),
            len: 0,
        }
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

#[cfg(test)]
mod seams {
    use super::*;
    use std::alloc::{alloc, dealloc, Layout};
    use std::cell::RefCell;
    #[derive(Default)]
    struct Fixture {
        map: usize,
        key: usize,
        src: *const Source,
        oom: bool,
        abort: bool,
        sizes: Vec<usize>,
        folds: Vec<usize>,
        drops: Vec<(usize, usize)>,
    }
    thread_local! {static F:RefCell<Fixture>=RefCell::default();}
    pub unsafe fn get(map: *const u8, key: *const u8) -> *const Source {
        F.with_borrow(|f| {
            assert_eq!((map as usize, key as usize), (f.map, f.key));
            f.src
        })
    }
    pub unsafe fn malloc(size: usize) -> *mut u8 {
        F.with_borrow_mut(|f| {
            f.sizes.push(size);
            if f.oom {
                std::ptr::null_mut()
            } else {
                alloc(Layout::from_size_align(size, 8).unwrap())
            }
        })
    }
    pub fn fail(a: usize, n: usize) -> ! {
        std::panic::panic_any((a, n))
    }
    pub unsafe fn fold(b: *const Input, e: *const Input, s: &mut Sink) {
        let n = e.offset_from(b) as usize;
        assert_eq!((*s.len, s.written), (0, 0));
        let stop = F.with_borrow_mut(|f| {
            assert_eq!(b, (*f.src).data);
            f.folds.push(n);
            f.abort
        });
        for i in 0..n {
            s.base.add(i).write(Row {
                expiry: [0; 2],
                name: [0; 3],
                rest: [(*b.add(i)).0[0], 0, 0],
            });
            *s.len = i + 1;
            if stop {
                panic!("partial")
            }
        }
    }
    pub unsafe fn cleanup(r: &mut Rows) {
        F.with_borrow_mut(|f| f.drops.push((r.capacity, r.len)));
        if r.capacity != 0 {
            dealloc(r.base.cast(), Layout::array::<Row>(r.capacity).unwrap())
        }
    }
    fn run(n: Option<usize>, oom: bool, abort: bool) {
        let state = [0u8; 0x46b0];
        let key = [0u8; 20];
        let inputs = [Input([41; 7]), Input([77; 7])];
        let src = Source {
            capacity: 5,
            data: inputs.as_ptr(),
            len: n.unwrap_or(0),
        };
        F.set(Fixture {
            map: state.as_ptr() as usize + 0x46a8,
            key: key.as_ptr() as usize,
            src: if n.is_some() { &src } else { std::ptr::null() },
            oom,
            abort,
            ..Fixture::default()
        });
        let result = std::panic::catch_unwind(|| unsafe { reader(state.as_ptr(), key.as_ptr()) });
        match result {
            Ok(r) => {
                assert!(!oom && !abort);
                assert_eq!((r.capacity, r.len), (src.len, src.len));
                if src.len == 0 {
                    assert_eq!(r.base as usize, 8)
                } else {
                    unsafe { assert_eq!((*r.base.add(1)).rest[0], 77) }
                }
                assert!(F.with_borrow(|f| f.drops.is_empty()));
            }
            Err(e) if oom => assert_eq!(e.downcast_ref::<(usize, usize)>(), Some(&(8, 128))),
            Err(e) => assert!(abort && e.downcast_ref::<&str>() == Some(&"partial")),
        }
        F.with_borrow(|f| {
            assert_eq!(f.sizes, if src.len > 0 { vec![128] } else { vec![] });
            assert_eq!(f.folds, if oom { vec![] } else { n.into_iter().collect() });
            assert_eq!(
                f.drops,
                if oom {
                    vec![]
                } else {
                    vec![(src.len, if abort { 1 } else { src.len })]
                }
            );
        });
    }
    #[test]
    fn miss() {
        run(None, false, false)
    }
    #[test]
    fn empty_hit() {
        run(Some(0), false, false)
    }
    #[test]
    fn hit() {
        run(Some(2), false, false)
    }
    #[test]
    fn null_allocation() {
        run(Some(2), true, false)
    }
    #[test]
    fn unwind() {
        run(Some(2), false, true)
    }
}
