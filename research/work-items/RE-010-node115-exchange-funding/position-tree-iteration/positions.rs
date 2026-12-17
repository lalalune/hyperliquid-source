use std::collections::{btree_map, vec_deque};
pub type Slot = [u64; 8];
pub enum Positions<'a> {
    Small(vec_deque::IterMut<'a, (u64, Slot)>),
    Large(btree_map::IterMut<'a, u64, Slot>),
}
impl<'a> Iterator for Positions<'a> {
    type Item = (&'a u64, &'a mut Slot);
    #[export_name = "next_position"]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(rows) => rows.next().map(|(key, value)| (&*key, value)),
            Self::Large(rows) => rows.next(),
        }
    }
}
