use std::collections::{BTreeMap, VecDeque};
pub enum History {
    Small(VecDeque<([u32; 5], [u32; 3])>),
    Large(BTreeMap<[u32; 5], [u32; 3]>),
}
#[repr(C)]
pub struct Row([u8; 20], String, History, u64, u64, u64);
#[inline(never)]
pub fn run() {
    assert_eq!(size_of::<Row>(), 104);
    std::hint::black_box(VecDeque::<Row>::insert as fn(&mut _, _, _));
    std::hint::black_box(VecDeque::<Row>::insert_mut as fn(&mut _, _, _) -> &mut _);
    std::hint::black_box(VecDeque::<Row>::push_back as fn(&mut _, _));
    std::hint::black_box(VecDeque::<Row>::push_front as fn(&mut _, _));
}

const _: () = {
    assert!(size_of::<Row>() == 104);
    assert!(align_of::<Row>() == 8);
    assert!(std::mem::offset_of!(Row, 1) == 24);
    assert!(std::mem::offset_of!(Row, 2) == 48);
    assert!(std::mem::offset_of!(Row, 5) == 96);
};
