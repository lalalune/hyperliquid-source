// MIT. Relative to each participant, not to the beginning of a journal entry.
#[repr(C)]
pub struct Side {
    first: Flag,
    prefix: [u64; 6 - DELTA / 8],
    tag: u32,
    skipped: [u8; 36],
    inner: MaybeUninit<Storage<Row>>,
    rest: [u8; 72],
    outer: ManuallyDrop<Storage<Row>>,
    body: [u8; 40],
    user: [u8; 20],
    tail: [u8; 20],
}
impl Drop for Side {
    #[inline(always)]
    fn drop(&mut self) {
        #[cfg(test)]
        dropped(self.user[0]);
        // Outer storage is live and the inner field is live exactly when the tag is not 2.
        unsafe {
            ManuallyDrop::drop(&mut self.outer);
            if self.tag != 2 {
                self.inner.assume_init_drop()
            }
        }
    }
}
#[repr(C)]
pub struct Inline([Side; 2], u64, u64, [u8; 37]);
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Side>() == 296 - DELTA);
    assert!(offset_of!(Side, user) == 256 - DELTA);
    assert!(offset_of!(Side, tag) == 56 - DELTA);
    assert!(offset_of!(Side, inner) == 96 - DELTA);
    assert!(offset_of!(Side, outer) == 192 - DELTA);
    assert!(offset_of!(Inline, 1) == 592 - 2 * DELTA);
    assert!(size_of::<Inline>() == 648 - 2 * DELTA);
};
