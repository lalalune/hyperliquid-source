#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry((i32, u32, u32), [u8; 20], u64);
#[repr(C)]
pub struct Heap {
    cap: usize,
    ptr: *mut Entry,
    len: usize,
}
extern "Rust" {
    fn grow_one(q: *mut Heap);
}
// The Rust layout used by this toolchain places the key first.
const _: () = {
    assert!(std::mem::size_of::<Entry>() == 40);
    assert!(std::mem::align_of::<Entry>() == 8);
    assert!(std::mem::offset_of!(Entry, 2) == 0);
    assert!(std::mem::offset_of!(Entry, 0) == 8);
    assert!(std::mem::offset_of!(Entry, 1) == 20);
};

/// Insert into a minimum heap ordered by time, account and key.
///
/// # Safety
/// q must exclusively own a valid vector of Entry with len initialized rows.
/// grow_one must preserve them and provide room for another row or diverge.
#[no_mangle]
pub unsafe fn push_item(q: *mut Heap, entry: Entry) {
    let pos = (*q).len;
    if pos == (*q).cap {
        grow_one(q);
    }
    (*q).ptr.add(pos).write(entry);
    (*q).len = pos.unchecked_add(1);
    let ptr = (*q).ptr;
    sift(ptr, pos);
}
#[inline]
unsafe fn sift(ptr: *mut Entry, pos: usize) {
    let mut gap = Gap {
        item: ptr.add(pos).read(),
        rows: std::slice::from_raw_parts_mut(ptr, pos.unchecked_add(1)),
        pos,
    };
    while gap.pos > 0 {
        let parent = (gap.pos - 1) >> 1;
        let upper = gap.rows.get_unchecked(parent);
        if *upper <= gap.item {
            break;
        }
        let data = gap.rows.as_mut_ptr();
        data.add(gap.pos)
            .copy_from_nonoverlapping(data.add(parent), 1);
        gap.pos = parent;
    }
}
// Restore the displaced entry to the last hole on every exit.
struct Gap<'a> {
    rows: &'a mut [Entry],
    item: Entry,
    pos: usize,
}
impl Drop for Gap<'_> {
    fn drop(&mut self) {
        unsafe {
            self.rows
                .as_mut_ptr()
                .add(self.pos)
                .copy_from_nonoverlapping(&self.item, 1);
        }
    }
}
