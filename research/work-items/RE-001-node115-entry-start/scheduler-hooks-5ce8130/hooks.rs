use std::sync::atomic::{AtomicUsize, Ordering};

#[repr(C)]
pub struct Hook(pub *const AtomicUsize, pub usize);

#[cfg(not(test))]
extern "C-unwind" {
    fn last(field: &mut Hook);
}

impl Drop for Hook {
    fn drop(&mut self) {
        if let Some(count) = unsafe { self.0.as_ref() } {
            if count.fetch_sub(1, Ordering::Release) == 1 {
                std::sync::atomic::fence(Ordering::Acquire);
                unsafe { last(self) }
            }
        }
    }
}

#[repr(C)]
pub struct Pair(pub Hook, pub Hook);

#[no_mangle]
pub unsafe fn hooks(fields: *mut Pair) {
    fields.drop_in_place()
}

#[cfg(test)]
unsafe fn last(field: &mut Hook) {
    if field.1 == 1 {
        panic!("first")
    }
    assert_eq!(field.1, 2);
    HITS.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
static HITS: AtomicUsize = AtomicUsize::new(0);

#[test]
fn cleanup() {
    for (n, m, throws) in [
        (0, 0, false),
        (1, 1, true),
        (2, 1, false),
        (1, 2, true),
        (0, 1, false),
    ] {
        let a = AtomicUsize::new(n);
        let b = AtomicUsize::new(m);
        let ptr = |v, p| if v == 0 { std::ptr::null() } else { p };
        HITS.store(0, Ordering::Relaxed);
        let result = std::panic::catch_unwind(|| unsafe {
            let mut pair =
                std::mem::ManuallyDrop::new(Pair(Hook(ptr(n, &a), 1), Hook(ptr(m, &b), 2)));
            hooks(&mut *pair)
        });
        assert_eq!(result.is_err(), throws);
        assert_eq!(a.load(Ordering::Relaxed), n.saturating_sub(1));
        assert_eq!(b.load(Ordering::Relaxed), m.saturating_sub(1));
        assert_eq!(HITS.load(Ordering::Relaxed), usize::from(m == 1));
    }
}
