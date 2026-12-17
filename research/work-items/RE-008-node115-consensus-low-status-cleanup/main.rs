//! Drop-layout probes. Only the owned fields and their offsets are inferred.
#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
struct StatusTail {
    bytes: Vec<u8>,
    opaque: [u64; 5],
    error: Option<anyhow::Error>,
}

#[repr(C)]
struct ServerValue {
    header: u64,
    bytes: Vec<u8>,
    words: Vec<u32>,
    opaque: [u64; 7],
    error: Option<anyhow::Error>,
}

fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<StatusTail> as unsafe fn(*mut StatusTail));
    std::hint::black_box(std::ptr::drop_in_place::<ServerValue> as unsafe fn(*mut ServerValue));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn allocation_and_dispatch_offsets() {
        assert_eq!(offset_of!(ServerValue, bytes), 8);
        assert_eq!(offset_of!(ServerValue, words), 32);
        assert_eq!(offset_of!(ServerValue, error), 112);
        assert_eq!(offset_of!(StatusTail, error), 64);
    }

    #[derive(Debug)]
    struct Count(Arc<AtomicUsize>);

    impl Drop for Count {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl std::fmt::Display for Count {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("cleanup probe")
        }
    }

    #[test]
    fn independent_buffers_and_optional_dispatch() {
        for mask in 0..8 {
            let count = Arc::new(AtomicUsize::new(0));
            let value = ServerValue {
                header: 0,
                bytes: Vec::with_capacity(mask & 1),
                words: Vec::with_capacity(mask & 2),
                opaque: [0; 7],
                error: (mask & 4 != 0).then(|| anyhow::Error::msg(Count(count.clone()))),
            };
            drop(value);
            assert_eq!(count.load(Ordering::SeqCst), mask >> 2);
        }
    }
}
