//! MIT. Static application seam of node #115 register_question.
//! Question layout follows src/node115-risk-question-add.
extern crate base;
use indexmap::IndexMap;
use std::collections::BTreeSet;
#[derive(Clone)]
#[repr(C)]
pub struct Question {
    name: String,
    description: String,
    fallback: u64,
    outcomes: BTreeSet<u64>,
    settled: BTreeSet<(u64, u64)>,
    marker: std::cell::Cell<()>,
}

#[repr(C)]
pub struct Book {
    prefix: [u64; 9],
    by_outcome: IndexMap<u64, u64>,
    other: [u64; 9],
    questions: IndexMap<u64, Question>,
    tail: [u64; 9],
    next: u64,
}

#[repr(C)]
pub struct Prepared(Question, u64, u64);

/// Consume one prepared entry. The saved owner is dropped if an insertion unwinds.
///
/// # Safety
/// The caller transfers exclusive ownership of a live prepared value. It must
/// keep its storage valid and unchanged through this call and never read or
/// drop it again, even on unwind. The shared reference models a read-only
/// input slot, not a reusable borrow. This probe is only compiled.
///
/// The clone reads the original storage. The saved owner and that storage
/// must never both be dropped. No mutation of the original occurs, and the
/// success path forgets the guard before taking the value for the return.
#[unsafe(no_mangle)]
pub unsafe fn apply(
    book: &mut Book,
    prepared: &std::mem::ManuallyDrop<Prepared>,
) -> (u64, Question) {
    let id = prepared.1;
    let question = unsafe { std::ptr::read(&prepared.0) };
    let outcome = prepared.2;
    book.questions.insert(id, prepared.0.clone());
    book.by_outcome.insert(outcome, id);
    book.next = book.next.saturating_add(1);
    std::mem::forget(question);
    (id, unsafe { std::ptr::read(&prepared.0) })
}

#[unsafe(no_mangle)]
pub fn copy_question(q: &Question) -> Question {
    q.clone()
}

#[unsafe(no_mangle)]
pub fn drain(x: std::collections::btree_set::IntoIter<u64>) {
    drop(x)
}

#[unsafe(no_mangle)]
pub fn dispose() -> unsafe fn(*mut Question) {
    std::ptr::drop_in_place::<Question>
}

#[unsafe(no_mangle)]
pub fn key(book: &mut Book, a: u64, b: u64) {
    book.by_outcome.entry(a).or_insert(b);
    book.questions.get_mut(&a).unwrap().fallback = b;
}

const _: () = {
    assert!(size_of::<Question>() == 104);
    assert!(size_of::<Prepared>() == 120);
    assert!(std::mem::offset_of!(Book, by_outcome) == 0x48);
    assert!(std::mem::offset_of!(Book, questions) == 0xd8);
    assert!(std::mem::offset_of!(Book, next) == 0x168);
};
