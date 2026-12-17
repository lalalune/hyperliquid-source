// Layout witness only. The indirect callback models one out-of-line destructor.
// It does not reconstruct the element payload or its cleanup logic.
use std::collections::VecDeque;

#[repr(C)]
pub struct Item([u64; 2], Payload<41>);

pub struct Payload<const N: usize>(pub fn(&mut [u64; N]), pub [u64; N]);

impl<const N: usize> Drop for Payload<N> {
    #[inline(never)]
    fn drop(&mut self) {
        (self.0)(&mut self.1)
    }
}

const _: () = assert!(size_of::<Item>() == 352);

pub fn append(rows: &mut VecDeque<([u8; 20], Vec<Item>)>, row: ([u8; 20], Vec<Item>)) {
    rows.push_back(row);
}
