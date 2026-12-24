//! RE-011 #3922. Fee history receipt copy witness. MIT.
#![deny(unsafe_op_in_unsafe_fn)]

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone)]
pub struct LogData {
    topics: Vec<[u8; 32]>,
    data: bytes::Bytes,
}

#[derive(Clone)]
pub struct Log {
    address: [u8; 20],
    data: LogData,
}

#[cfg_attr(not(test), derive(Clone))]
pub struct Receipt {
    kind: u8,
    success: bool,
    cumulative_gas: u64,
    logs: Vec<Log>,
}

pub struct Output {
    logs: Vec<Log>,
    cumulative_gas: u64,
    success: bool,
    kind: u8,
}

impl From<Receipt> for Output {
    fn from(r: Receipt) -> Self {
        Self {
            kind: r.kind,
            success: r.success,
            cumulative_gas: r.cumulative_gas,
            logs: r.logs,
        }
    }
}

const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Log>() == 80 && size_of::<LogData>() == 56);
    assert!(offset_of!(Log, data) == 0 && offset_of!(Log, address) == 56);
    assert!(offset_of!(LogData, topics) == 0 && offset_of!(LogData, data) == 24);
    assert!(size_of::<Receipt>() == 40 && size_of::<Output>() == 40);
    assert!(offset_of!(Receipt, logs) == 0 && offset_of!(Output, logs) == 0);
    assert!(offset_of!(Receipt, cumulative_gas) == 24 && offset_of!(Output, cumulative_gas) == 24);
    assert!(offset_of!(Receipt, success) == 32 && offset_of!(Output, success) == 32);
    assert!(offset_of!(Receipt, kind) == 33 && offset_of!(Output, kind) == 33);
};

#[inline(never)]
fn receipt_clone(rows: std::slice::Iter<'_, Receipt>) -> Vec<Output> {
    // Reserve exactly one slot per input, with no initialized rows yet.
    let slots = Box::<[Output]>::new_uninit_slice(rows.len());
    let count = slots.len();
    let ptr = Box::into_raw(slots).cast::<Output>();
    // SAFETY: The global allocator supplied the boxed slice. MaybeUninit<Output>
    // has Output's size and alignment. The box owns exactly count slots, even
    // when empty, and gives up ownership above. Zero length exposes no
    // uninitialized values. Vec::extend tracks the initialized prefix on panic.
    let mut out = unsafe { Vec::from_raw_parts(ptr, 0, count) };
    out.extend(rows.cloned().map(Output::from));
    out
}

fn main() {
    std::hint::black_box(<Vec<Log> as Clone>::clone as fn(&Vec<Log>) -> _);
    std::hint::black_box(receipt_clone as fn(_) -> _);
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::sync::Arc;

    struct Owner(Arc<Vec<u8>>);
    impl AsRef<[u8]> for Owner {
        fn as_ref(&self) -> &[u8] {
            self.0.as_slice()
        }
    }

    fn row(i: u8) -> Receipt {
        let logs = (0..i % 4)
            .map(|j| Log {
                address: [i + j; 20],
                data: LogData {
                    topics: vec![[i; 32]; j as usize],
                    data: Bytes::from_owner(Owner(Arc::new(vec![j, i]))),
                },
            })
            .collect();
        Receipt {
            kind: i % 5,
            success: i % 2 == 0,
            cumulative_gas: [0, 1, 1 << 63, u64::MAX][i as usize % 4],
            logs,
        }
    }

    // Only test builds replace the derived Clone for fault injection.
    impl Clone for Receipt {
        fn clone(&self) -> Self {
            assert_ne!(self.kind, u8::MAX, "injected receipt clone failure");
            Self {
                kind: self.kind,
                success: self.success,
                cumulative_gas: self.cumulative_gas,
                logs: self.logs.clone(),
            }
        }
    }

    #[test]
    fn an_unwind_releases_the_completed_prefix() {
        for failed in 0..8 {
            let owner = Arc::new(vec![4, 2]);
            let mut input: Vec<_> = (0..8).map(|_| row(1)).collect();
            for r in &mut input {
                r.logs[0].data.data = Bytes::from_owner(Owner(owner.clone()));
            }
            input[failed].kind = u8::MAX;
            let caught = std::panic::catch_unwind(|| receipt_clone(input.iter()));
            assert!(caught.is_err());
            assert_eq!(Arc::strong_count(&owner), 9);
            drop(input);
            assert_eq!(Arc::strong_count(&owner), 1);
        }
    }

    #[test]
    fn all_subranges_preserve_scalars_and_copy_owners() {
        let receipts: Vec<_> = (0..=32).map(row).collect();
        for start in 0..=receipts.len() {
            for end in start..=receipts.len() {
                let slice = &receipts[start..end];
                let out = receipt_clone(slice.iter());
                assert_eq!(out.capacity(), slice.len());
                assert_eq!(out.len(), slice.len());
                for (a, b) in slice.iter().zip(&out) {
                    assert_eq!(a.kind, b.kind);
                    assert_eq!(a.success, b.success);
                    assert_eq!(a.cumulative_gas, b.cumulative_gas);
                    assert_eq!(a.logs.len(), b.logs.len());
                    if !a.logs.is_empty() {
                        assert_ne!(a.logs.as_ptr(), b.logs.as_ptr());
                    }
                    for (src, dst) in a.logs.iter().zip(&b.logs) {
                        assert_eq!(src.address, dst.address);
                        assert_eq!(src.data.topics, dst.data.topics);
                        if !src.data.topics.is_empty() {
                            assert_ne!(src.data.topics.as_ptr(), dst.data.topics.as_ptr());
                        }
                        assert_eq!(src.data.data, dst.data.data);
                        assert_eq!(src.data.data.as_ptr(), dst.data.data.as_ptr());
                    }
                }
            }
        }
    }

    #[test]
    fn bytes_remain_live_after_either_drop_order() {
        for source_first in [false, true] {
            let owner = Arc::new(vec![1, 3, 7]);
            let mut src = [row(1)];
            src[0].logs[0].data.data = Bytes::from_owner(Owner(owner.clone()));
            let out = receipt_clone(src.iter());
            if source_first {
                drop(src);
                assert_eq!(out[0].logs[0].data.data.as_ref(), &[1, 3, 7]);
                drop(out);
            } else {
                drop(out);
                assert_eq!(src[0].logs[0].data.data.as_ref(), &[1, 3, 7]);
                drop(src);
            }
            assert_eq!(Arc::strong_count(&owner), 1);
        }
    }
}
