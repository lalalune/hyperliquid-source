#![no_std]

#[cfg(not(test))]
extern "C" {
    fn plain_allocate(size: usize) -> usize;
    fn mallocx(size: usize, flags: i32) -> usize;
    fn plain_resize(ptr: usize, size: usize) -> usize;
    fn aligned_resize(ptr: usize, size: usize, flags: i32) -> usize;
}

#[repr(C)]
pub struct Output {
    failure: usize,
    payload: Payload,
}
#[repr(C)]
pub union Payload {
    error: Option<(core::num::NonZeroUsize, usize)>,
    success: (*mut u8, usize),
}

/// # Safety
/// Use a valid layout alignment. For resize, supply an owned live allocation
/// from the matching allocator and a positive new size. Success transfers
/// ownership. Inspect only the payload selected by failure.
#[no_mangle]
pub unsafe fn grow(
    out: &mut core::mem::MaybeUninit<Output>,
    cap: usize,
    ptr: usize,
    count: usize,
    alignment: core::num::NonZeroUsize,
    stride: usize,
) {
    let align = alignment.get();

    let (bytes, overflow) = stride.overflowing_mul(count);
    let record = out.as_mut_ptr();
    let failed = if overflow | (bytes > (1usize << 63) - align) {
        core::ptr::addr_of_mut!((*record).payload.error).write(None);
        true
    } else {
        let flags = || {
            if align <= 16 && align <= bytes {
                0
            } else {
                align.trailing_zeros() as i32
            }
        };
        let addr = if cap != 0 {
            match flags() {
                0 => plain_resize(ptr, bytes),
                mode => aligned_resize(ptr, bytes, mode),
            }
        } else if bytes == 0 {
            align
        } else {
            match flags() {
                0 => plain_allocate(bytes),
                mode => mallocx(bytes, mode),
            }
        };
        if addr == 0 {
            core::ptr::addr_of_mut!((*record).payload.error).write(Some((alignment, bytes)));
            true
        } else {
            core::ptr::addr_of_mut!((*record).payload.success).write((addr as *mut u8, bytes));
            false
        }
    };
    core::ptr::addr_of_mut!((*record).failure).write(failed as usize);
}

#[cfg(test)]
use tests::*;

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    static CALL: AtomicUsize = AtomicUsize::new(0);
    static REQUEST: AtomicUsize = AtomicUsize::new(0);
    static RESPONSE: AtomicUsize = AtomicUsize::new(0x8000);

    fn record(tag: usize, bytes: usize) -> usize {
        assert_eq!(CALL.swap(tag, SeqCst), 0);
        REQUEST.store(bytes, SeqCst);
        RESPONSE.load(SeqCst)
    }
    pub fn plain_allocate(bytes: usize) -> usize {
        record(1, bytes)
    }
    pub fn mallocx(bytes: usize, mode: i32) -> usize {
        record(100 + mode as usize, bytes)
    }
    pub fn plain_resize(ptr: usize, bytes: usize) -> usize {
        assert_eq!(ptr, 0x4000);
        record(2, bytes)
    }
    pub fn aligned_resize(ptr: usize, bytes: usize, mode: i32) -> usize {
        assert_eq!(ptr, 0x4000);
        record(200 + mode as usize, bytes)
    }

    fn check(
        cap: usize,
        count: usize,
        align: usize,
        stride: usize,
        call: usize,
        expected: (usize, usize, Option<usize>),
    ) {
        let mut out = core::mem::MaybeUninit::uninit();
        unsafe {
            grow(
                &mut out,
                cap,
                0x4000,
                count,
                align.try_into().unwrap(),
                stride,
            );
            let result = out.assume_init();
            assert_eq!(result.failure, expected.0);
            let fields = if result.failure == 0 {
                let (p, n) = result.payload.success;
                (p as usize, Some(n))
            } else {
                result
                    .payload
                    .error
                    .map_or((0, None), |(a, n)| (a.get(), Some(n)))
            };
            assert_eq!(fields, (expected.1, expected.2));
        }
        assert_eq!(CALL.swap(0, SeqCst), call);
        if call != 0 {
            assert_eq!(REQUEST.load(SeqCst), expected.2.unwrap());
        }
    }

    #[test]
    fn reserve_edges() {
        let limit = (1usize << 63) - 8;
        check(0, usize::MAX, 8, 32, 0, (1, 0, None));
        check(1, limit + 1, 8, 1, 0, (1, 0, None));
        check(0, limit, 8, 1, 1, (0, 0x8000, Some(limit)));
        check(0, 0, 8, 32, 0, (0, 8, Some(0)));
        check(0, 4, 8, 32, 1, (0, 0x8000, Some(128)));
        check(4, 8, 8, 32, 2, (0, 0x8000, Some(256)));
        check(0, 1, 16, 16, 1, (0, 0x8000, Some(16)));
        check(0, 1, 16, 15, 104, (0, 0x8000, Some(15)));
        check(1, 2, 32, 32, 205, (0, 0x8000, Some(64)));
        RESPONSE.store(0, SeqCst);
        check(0, 2, 32, 32, 105, (1, 32, Some(64)));
        check(4, 8, 8, 32, 2, (1, 8, Some(256)));
    }
}
