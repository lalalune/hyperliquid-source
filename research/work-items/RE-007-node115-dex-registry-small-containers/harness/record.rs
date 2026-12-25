//! `Lists` stands in for an owner whose drop is a separate
//! function in #115 (0x2775db0, 0x5946950, 0x5b0c100); its real fields are not reconstructed here.
#[cfg(not(test))]
unsafe extern "Rust" {
    fn leaf_drop(leaf: *mut Leaf);
}
#[cfg(test)]
thread_local!(pub static DROPPED: std::cell::RefCell<Vec<u64>> = const { std::cell::RefCell::new(Vec::new()) });
#[cfg(test)]
unsafe fn leaf_drop(leaf: *mut Leaf) {
    DROPPED.with_borrow_mut(|d| d.push(unsafe { (*leaf).0 }));
}
pub struct Leaf(pub u64, pub u64);
impl Drop for Leaf {
    fn drop(&mut self) {
        unsafe { leaf_drop(self) }
    }
}
/// A string or one of three unit values, stored in the string's capacity word.
pub enum Note {
    Unset,
    Text(String),
    Empty,
    Missing,
}
pub struct Lists {
    pub a: Vec<Leaf>,
    pub b: Vec<(u64, Leaf)>,
    pub c: Vec<(Leaf, u64, Leaf)>,
    pub d: u64,
    pub e: u64,
}
/// 88 bytes: an owner of lists, or a note.
pub enum Action {
    Lists(Lists),
    Note(Note),
}
#[cfg(test)]
pub fn sample(n: u64) -> Lists {
    Lists { a: vec![Leaf(n, 0)], b: vec![(0, Leaf(n + 1, 0))], c: vec![], d: 0, e: 0 }
}
