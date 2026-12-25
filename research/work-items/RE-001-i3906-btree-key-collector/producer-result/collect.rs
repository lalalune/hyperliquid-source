// SPDX-License-Identifier: MIT
use std::collections::LinkedList;
type Address = [u8; 20];
type Batches = LinkedList<Vec<Ranked>>;

#[repr(C)]
pub struct Task<'a>(Vec<&'a Address>, [usize; 5]);

#[cfg(not(test))]
extern "Rust" {
    fn producer(keys: Vec<&Address>, captures: &[usize; 5], len: usize) -> Batches;
}

#[inline(never)]
fn drive(keys: Vec<&Address>, captures: &[usize; 5], len: usize) -> Batches {
    unsafe { producer(keys, captures, len) }
}

// Unknown output count on the selected-key filter path.
#[allow(dead_code)]
enum Chunks {
    One(Vec<Ranked>),
    Many(Batches),
}

fn gather(task: Task) -> Chunks {
    let input = task;
    let captures = &input.1;
    let len = input.0.len();
    Chunks::Many(drive(input.0, captures, len))
}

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
    match gather(task) {
        Chunks::One(batch) => fill(batch.into_iter(), &mut set),
        Chunks::Many(list) => {
            for batch in list {
                fill(batch.into_iter(), &mut set)
            }
        }
    }
    set
}

// Test fixture for the unimplemented producer. Exercise only the handoff.
#[cfg(test)]
unsafe fn producer(keys: Vec<&Address>, captures: &[usize; 5], len: usize) -> Batches {
    assert_eq!(*captures, [7, 11, 13, 17, 19]);
    assert_eq!(keys.len(), len);
    let mut result = Batches::new();
    for part in keys.chunks(3) {
        result.push_back(Vec::new());
        result.push_back(part.iter().map(|k| Ranked(Score(0), **k)).collect());
    }
    result
}

#[test]
fn transfer() {
    assert_eq!(std::mem::size_of::<Task>(), 64);
    assert_eq!(std::mem::offset_of!(Task, 1), 24);
    assert_eq!(std::mem::size_of::<Batches>(), 24);
    for count in [0, 1, 3, 4, 12, 65, 257] {
        let keys: Vec<_> = (0..count).rev().map(|i| [(i % 67) as u8; 20]).collect();
        let task = Task(keys.iter().collect(), [7, 11, 13, 17, 19]);
        let actual: Vec<_> = project(task).into_iter().map(|x| x.1).collect();
        let expected: Vec<_> = (0..count.min(67)).map(|i| [i as u8; 20]).collect();
        assert_eq!(actual, expected);
    }
}
