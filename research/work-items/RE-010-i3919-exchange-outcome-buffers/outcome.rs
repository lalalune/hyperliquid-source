#[cfg(not(test))]
#[path = "../RE-010-i3919-exchange-begin-block-drops-wave2/probe/base/src/lib.rs"]
#[allow(dead_code)]
mod je;
type Pair = (u64, u64);
#[repr(u32)]
pub enum Payload {
    First([u64; 8], Vec<Pair>),
    Second([u64; 8], Vec<Pair>),
    Empty,
}
#[repr(C)]
pub struct Outcome {
    payload: Payload,
    other: [u64; 3],
    always: Vec<Pair>,
}
#[used]
static RELEASE: unsafe fn(*mut Outcome) = std::ptr::drop_in_place;
/// Allocate an outcome buffer, using the sized-free allocator in the object build.
///
/// # Safety
/// The size must be at least eight bytes and fit an 8-aligned Layout.
/// The caller must release the allocation with the same layout.
#[no_mangle]
pub unsafe fn allocate(size: usize) -> std::ptr::NonNull<u8> {
    use std::alloc::{alloc, handle_alloc_error, Layout};
    std::hint::assert_unchecked(size >= 8 && size <= isize::MAX as usize - 7);
    let layout = Layout::from_size_align_unchecked(size, 8);
    std::ptr::NonNull::new(alloc(layout)).unwrap_or_else(|| handle_alloc_error(layout))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allocation_layouts() {
        for size in [16, 32] {
            let layout = std::alloc::Layout::from_size_align(size, 8).unwrap();
            unsafe {
                let p = allocate(size).as_ptr();
                assert!(p.cast::<Pair>().is_aligned());
                p.write_bytes(7, size);
                assert_eq!(p.add(size - 1).read(), 7);
                std::alloc::dealloc(p, layout);
            }
        }
    }
    #[test]
    fn tagged_and_common_storage() {
        for payload in [
            Payload::First([0; 8], vec![(1, 2)]),
            Payload::Second([0; 8], vec![(3, 4); 2]),
            Payload::Empty,
        ] {
            let item = Outcome {
                payload,
                other: [0; 3],
                always: vec![(5, 6)],
            };
            assert_eq!(std::mem::size_of::<Pair>(), 16);
            assert_eq!(std::mem::offset_of!(Outcome, always), 0x78);
            if let Payload::First(_, v) | Payload::Second(_, v) = &item.payload {
                assert_eq!(
                    std::ptr::from_ref(v).addr() - std::ptr::from_ref(&item).addr(),
                    0x48
                );
            }
            let mut item = std::mem::ManuallyDrop::new(item);
            unsafe { RELEASE(&mut *item) }
        }
    }
}
