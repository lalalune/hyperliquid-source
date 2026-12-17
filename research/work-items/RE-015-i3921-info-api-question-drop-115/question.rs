use std::collections::BTreeMap;
use std::hint::black_box;

#[repr(C)]
#[derive(Clone)]
pub struct Reply {
    pub name: String,
    pub description: String,
    pub metadata: [u64; 2],
    #[cfg(not(wide))]
    pub outcomes: BTreeMap<u32, u32>,
    #[cfg(wide)]
    pub outcomes: BTreeMap<u64, u64>,
}

#[derive(Clone)]
pub struct Question(pub Option<Reply>);

#[inline(never)]
pub fn keep() {
    black_box(Question::clone as fn(&Question) -> Question);
    black_box(std::ptr::drop_in_place::<Question> as unsafe fn(*mut Question));
}
