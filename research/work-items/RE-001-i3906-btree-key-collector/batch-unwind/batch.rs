// SPDX-License-Identifier: MIT
use std::collections::LinkedList;
type Batches = LinkedList<Vec<Ranked>>;
type Address = [u8; 20];

#[repr(C)]
pub struct Task<'a>(Vec<&'a Address>, [usize; 5]);

extern "Rust" {
    fn producer(keys: Vec<&Address>, captures: &[usize; 5], len: usize) -> Batches;
}

#[inline(never)]
fn drive(keys: Vec<&Address>, captures: &[usize; 5], len: usize) -> Batches {
    unsafe { producer(keys, captures, len) }
}

#[inline(never)]
fn add(set: &mut Selection, key: Ranked) {
    set.insert(key);
}

#[inline(never)]
fn fill(batch: std::vec::IntoIter<Ranked>, set: &mut Selection) {
    batch.for_each(|key| add(set, key))
}

#[no_mangle]
pub fn project(task: Task) -> Selection {
    let mut set = Selection::new();
    let batches = {
        let input = task;
        let captures = &input.1;
        let len = input.0.len();
        drive(input.0, captures, len)
    };
    for batch in batches {
        fill(batch.into_iter(), &mut set)
    }
    set
}
