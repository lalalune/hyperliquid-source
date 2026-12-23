//! RE-002 #11390 (project-authored, MIT):
//! 48-byte stable-sort element layout matching node #115 assets account selector sort
//! (0x4279160 quicksort and 0x3de6820 drift::sort, siblings of registered helpers
//! 0x435a270 median3_rec, 0x43672a0 sort4_stable, 0x438af30 small_sort_general_with_scratch,
//! 0x4363500 insert_tail). Field names are stand-ins; layout and Ord match #115.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum E {
    A,
    B(u64),
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct K {
    pub user: User,
    pub a: E,
    pub b: i64,
}

const _: () = assert!(std::mem::size_of::<K>() == 48);

#[inline(never)]
pub fn sort_a(v: &mut [K]) {
    v.sort();
}
