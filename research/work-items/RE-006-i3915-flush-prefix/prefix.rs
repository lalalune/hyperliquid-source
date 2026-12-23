// MIT. Relative to each participant, not to the beginning of a journal entry.
#[repr(C)]
pub struct Side {
    first: Flag,
    prefix: [u64; 6 - DELTA / 8],
    tag: ManuallyDrop<Option<Slot>>,
    rest: [u8; 72],
    outer: ManuallyDrop<Option<Rows>>,
    body: [u8; 40],
    user: [u8; 20],
    tail: [u8; 20],
}
impl Drop for Side {
    #[inline(always)]
    fn drop(&mut self) {
        #[cfg(test)]
        dropped(self.user[0]);
        // Both options are initialized. Their buffers cannot unwind during release.
        unsafe {
            ManuallyDrop::drop(&mut self.outer);
            ManuallyDrop::drop(&mut self.tag)
        }
    }
}
#[repr(C)]
pub struct Inline([Side; 2], u64, u64, [u8; 37]);
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Option<Slot>>() == 64);
    assert!(offset_of!(Slot, 2) == 40);
    assert!(size_of::<Side>() == 296 - DELTA);
    assert!(offset_of!(Side, user) == 256 - DELTA);
    assert!(offset_of!(Side, tag) == 56 - DELTA);

    assert!(offset_of!(Side, outer) == 192 - DELTA);
    assert!(offset_of!(Inline, 1) == 592 - 2 * DELTA);
    assert!(size_of::<Inline>() == 648 - 2 * DELTA);
};
/// # Safety
/// The slice must contain exactly the initialized sides and be exclusively owned.
#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe fn release_partial(s: *mut [Side]) {
    unsafe { std::ptr::drop_in_place(s) }
}
// Own only the initialized prefix while building a pair. An unwind must
// release the first side exactly once if the second clone never returns.
struct Built<'a>(&'a mut [MaybeUninit<Side>], usize);
impl Drop for Built<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        let live = std::ptr::slice_from_raw_parts_mut(self.0.as_mut_ptr().cast::<Side>(), self.1);
        // Each successful write precedes the increment. No other owner
        // exists until the guard is forgotten after the second write.
        unsafe { release_partial(live) }
    }
}
#[inline(always)]
unsafe fn pair(it: &mut std::slice::Iter<'_, Side>) -> [Side; 2] {
    let mut slots = [const { MaybeUninit::<Side>::uninit() }; 2];
    let mut made = Built(&mut slots, 0);
    for i in 0..2 {
        made.0[i].write(unsafe { duplicate(it) });
        made.1 += 1;
    }
    std::mem::forget(made);
    // Both sides initialized, move them out once.
    unsafe { slots.as_ptr().cast::<[Side; 2]>().read() }
}
