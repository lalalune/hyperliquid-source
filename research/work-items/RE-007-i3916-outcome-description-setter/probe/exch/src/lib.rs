//! MIT. Static node #115 question and outcome text setters (risk 3916 part list).
//! Question and Book layout follow RE-010-i3919-exchange-question-validate.
extern crate base;
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::mem::MaybeUninit;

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
pub struct Outcome {
    name: String,
    head: [u64; 8],
    description: String,
    tail: [u64; 4],
}

#[repr(C)]
pub struct Book {
    prefix: [u64; 9],
    by_outcome: IndexMap<u64, u64>,
    outcomes: IndexMap<u64, Outcome>,
    questions: IndexMap<u64, Question>,
    tail: [u64; 9],
    next: u64,
    gap: [u64; 8],
    limit: u64,
}

#[repr(C, align(16))]
pub struct Excess(MaybeUninit<usize>, usize);

#[repr(u16)]
pub enum Error {
    Other = 0,
    UnknownId = 0x155,
    TooLong(Excess) = 0x158,
    Text(&'static str) = 401,
    Outcome(u8) = 403,
    Wide([u128; 6]) = 417,
}

const MAX_TEXT: usize = 3000;

fn checked_text(text: String) -> Result<String, Error> {
    if text.len() > MAX_TEXT {
        return Err(Error::TooLong(Excess(MaybeUninit::uninit(), text.len())));
    }
    Ok(text)
}

#[unsafe(no_mangle)]
pub fn set_question_description(book: &mut Book, id: u64, text: String) -> Result<(), Error> {
    let Some(question) = book.questions.get_mut(&id) else {
        return Err(Error::UnknownId);
    };
    let text = checked_text(text)?;
    let mut t = std::mem::ManuallyDrop::new(text);
    question.description = unsafe { String::from_raw_parts(t.as_mut_ptr(), t.len(), t.capacity()) };
    Ok(())
}

#[unsafe(no_mangle)]
pub fn set_outcome_description(book: &mut Book, id: u64, text: String) -> Result<(), Error> {
    let Some(outcome) = book.outcomes.get_mut(&id) else {
        return Err(Error::UnknownId);
    };
    let text = checked_text(text)?;
    let mut t = std::mem::ManuallyDrop::new(text);
    outcome.description = unsafe { String::from_raw_parts(t.as_mut_ptr(), t.len(), t.capacity()) };
    Ok(())
}

#[unsafe(no_mangle)]
pub fn has_question(book: &Book, id: u64) -> bool {
    book.questions.contains_key(&id)
}

#[unsafe(no_mangle)]
pub fn has_outcome(book: &Book, id: u64) -> bool {
    book.outcomes.contains_key(&id)
}

// Company from RE-010-i3919-exchange-question-validate: the same IndexMap helper users as node #115.
#[repr(C)]
pub struct Prepared(Question, u64, u64);
pub struct Pair(String, String);
pub struct Request(Pair);
#[repr(C)]
pub struct Spot([u64; 64]);
unsafe extern "Rust" {
    fn lookup(spot: &Spot, key: u64, side: bool) -> Result<u64, u8>;
}
#[inline(never)]
fn check(spot: &Spot, key: u64, side: bool) -> Result<u64, u8> {
    unsafe { lookup(spot, key, side) }
}
#[unsafe(no_mangle)]
pub fn check_ptr() -> *const () {
    check as *const ()
}
#[unsafe(no_mangle)]
pub fn dispose() -> unsafe fn(*mut Request) {
    std::ptr::drop_in_place::<Request>
}
#[unsafe(no_mangle)]
pub fn validate(book: &Book, key: u64, request: Request, spot: &Spot) -> Result<Prepared, Error> {
    if let Some(reason) = if book.next >= 1_000_000 {
        Some("question limit exceeded")
    } else if book.limit <= book.questions.len() as u64 {
        Some("active question limit exceeded")
    } else {
        None
    } {
        return Err(Error::Text(reason));
    }
    let id = book.next;
    if book.questions.contains_key(&id) {
        return Err(Error::Text("invalid question"));
    }
    if book.by_outcome.contains_key(&key) {
        return Err(Error::Text("invalid fallback outcome"));
    }
    for side in [false, true] {
        if check(spot, key, side).map_err(|_| Error::Outcome(8))? != 0 {
            return Err(Error::Outcome(9));
        }
    }
    let pair = request.0;
    let question = Question {
        name: pair.0,
        description: pair.1,
        fallback: key,
        outcomes: BTreeSet::new(),
        settled: BTreeSet::new(),
        marker: std::cell::Cell::new(()),
    };
    Ok(Prepared(question, id, key))
}

#[unsafe(no_mangle)]
pub fn add_outcome(book: &mut Book, a: u64, o: Outcome) {
    book.outcomes.entry(a).or_insert(o);
}

#[unsafe(no_mangle)]
pub fn both(book: &mut Book, a: u64, b: u64, q: Question) {
    book.questions.entry(a).or_insert(q);
    book.by_outcome.entry(b).or_insert(a);
}
const _: () = {
    assert!(size_of::<Question>() == 104);
    assert!(size_of::<Outcome>() == 0x90);
    assert!(std::mem::offset_of!(Outcome, description) == 0x58);
    assert!(std::mem::offset_of!(Book, by_outcome) == 0x48);
    assert!(std::mem::offset_of!(Book, outcomes) == 0x90);
    assert!(std::mem::offset_of!(Book, questions) == 0xd8);
};
