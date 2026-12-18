#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;

use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    ptr::drop_in_place,
};

#[repr(C)]
pub struct Value([u64; 2], Option<String>, u8, u8, u8);

impl Clone for Value {
    fn clone(&self) -> Self {
        let last = self.4;
        let id = [self.0[0], self.0[1]];
        let text = self.1.clone();
        Value(id, text, self.2, self.3, last)
    }
}

type Outer = BTreeMap<u8, Value>;
fn main() {
    black_box(VecDeque::<(u8, Value)>::clone as *const ());
    black_box(Outer::clone as *const ());
    black_box(drop_in_place::<Outer> as *const ());
}
