#![forbid(unsafe_code)]
use indexmap::IndexMap;

#[repr(C)]
#[derive(Default)]
pub struct Outcome {
    prefix: [u128; 5],
    word: u64,
    description: String,
    suffix: [u64; 4],
}

#[repr(C)]
#[derive(Default)]
pub struct Question {
    prefix: [u64; 3],
    description: String,
    suffix: [u64; 7],
}

#[repr(C)]
#[derive(Default)]
pub struct Book {
    ids: [IndexMap<u64, u64>; 2],
    outcomes: IndexMap<u64, Outcome>,
    questions: IndexMap<u64, Question>,
}

#[repr(u16)]
#[derive(Debug)]
pub enum Failure {
    Other(String, String) = 0,
    Missing = 0x155,
    TooLong(std::mem::MaybeUninit<[u64; 2]>, usize) = 0x158,
    Last = 0x1a1,
}

#[inline(never)]
pub fn outcome(book: &mut Book, id: u64, text: String) -> Result<(), Failure> {
    let row = book.outcomes.get_mut(&id).ok_or(Failure::Missing)?;
    row.description =
        checked(text).map_err(|n| Failure::TooLong(std::mem::MaybeUninit::uninit(), n))?;
    Ok(())
}

#[inline(never)]
pub fn question(book: &mut Book, id: u64, text: String) -> Result<(), Failure> {
    let row = book.questions.get_mut(&id).ok_or(Failure::Missing)?;
    row.description =
        checked(text).map_err(|n| Failure::TooLong(std::mem::MaybeUninit::uninit(), n))?;
    Ok(())
}
use indexmap::map::RawEntryApiV1;
#[inline(never)]
pub fn insert_outcome(b: &mut Book, k: u64) -> &mut Outcome {
    b.outcomes.entry(k).or_default()
}
#[inline(never)]
pub fn insert_question(b: &mut Book, k: u64) -> &mut Question {
    b.questions.entry(k).or_default()
}
#[inline(never)]
pub fn find_outcome(b: &Book, h: u64, k: u64) -> Option<&Outcome> {
    b.outcomes
        .raw_entry_v1()
        .from_key_hashed_nocheck(h, &k)
        .map(|r| r.1)
}
#[inline(never)]
pub fn find_question(b: &Book, h: u64, k: u64) -> Option<&Question> {
    b.questions
        .raw_entry_v1()
        .from_key_hashed_nocheck(h, &k)
        .map(|r| r.1)
}
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box((
        outcome as fn(&mut Book, u64, String) -> _,
        question as fn(&mut Book, u64, String) -> _,
        insert_outcome as fn(&mut Book, u64) -> &mut Outcome,
        insert_question as fn(&mut Book, u64) -> &mut Question,
        find_outcome as fn(&Book, u64, u64) -> Option<&Outcome>,
        find_question as fn(&Book, u64, u64) -> Option<&Question>,
    ));
}
#[inline(always)]
fn checked(text: String) -> Result<String, usize> {
    if text.len() > 3000 {
        return Err(text.len());
    }
    Ok(text)
}

#[test]
fn replace_boundaries() {
    for (update, is_question) in [
        (
            outcome as fn(&mut Book, u64, String) -> Result<(), Failure>,
            false,
        ),
        (question, true),
    ] {
        let mut b = Book::default();
        let limit = "é".repeat(1500);
        let over = format!("{limit}x");
        assert!(matches!(
            update(&mut b, 7, over.clone()),
            Err(Failure::Missing)
        ));
        for id in [7, 9] {
            insert_outcome(&mut b, id).description = "old".into();
            insert_question(&mut b, id).description = "old".into();
            assert!(matches!(
                update(&mut b, 8, limit.clone()),
                Err(Failure::Missing)
            ));
            update(&mut b, id, limit.clone()).unwrap();
            assert!(matches!(
                update(&mut b, id, over.clone()),
                Err(Failure::TooLong(_, 3001))
            ));
            assert_eq!(
                b.outcomes[&id].description,
                if is_question { "old" } else { &limit }
            );
            assert_eq!(
                b.questions[&id].description,
                if is_question { &limit } else { "old" }
            );
            update(&mut b, id, String::new()).unwrap();
            assert!(if is_question {
                b.questions[&id].description.is_empty()
            } else {
                b.outcomes[&id].description.is_empty()
            });
        }
    }
}
