#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct SizedAlloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }
    unsafe impl GlobalAlloc for SizedAlloc {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            _rjem_mallocx(
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            _rjem_sdallocx(
                p,
                l.size(),
                if l.align() <= 16 && l.size() >= l.align() {
                    0
                } else {
                    l.align().trailing_zeros() as i32
                },
            )
        }
    }
    #[global_allocator]
    static A: SizedAlloc = SizedAlloc;
}

#[repr(C)]
pub struct Bounds([u64; 23], u64);
#[repr(u16)]
pub enum Error {
    Other([u128; 6]),
    Unknown(u64) = 250,
    Last = 417,
}
#[inline(never)]
fn gather(it: impl Iterator<Item = Result<u64, Error>>) -> Result<Vec<u64>, Error> {
    it.collect()
}
#[no_mangle]
pub fn operate(v: Vec<u64>, context: &Bounds) -> Result<Vec<u64>, Error> {
    gather(v.into_iter().map(|x| {
        if x < context.1 {
            Ok(x)
        } else {
            Err(Error::Unknown(x))
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn empty_reuse_and_first_failure() {
        let bounds = Bounds([0; 23], 5);
        assert!(matches!(operate(Vec::new(), &bounds), Ok(v) if v.is_empty()));
        let mut values = Vec::with_capacity(10);
        values.extend([4, 0, 4]);
        let ptr = values.as_ptr();
        let cap = values.capacity();
        assert!(
            matches!(operate(values, &bounds), Ok(v) if v == [4, 0, 4] && v.as_ptr() == ptr && v.capacity() == cap)
        );
        assert!(matches!(
            operate(vec![4, 5, 9], &bounds),
            Err(Error::Unknown(5))
        ));
        assert!(matches!(
            operate(vec![u64::MAX], &bounds),
            Err(Error::Unknown(u64::MAX))
        ));
        assert!(matches!(
            operate(vec![0], &Bounds([0; 23], 0)),
            Err(Error::Unknown(0))
        ));
    }
}
