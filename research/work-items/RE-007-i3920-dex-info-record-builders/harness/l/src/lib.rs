#![forbid(unsafe_code)]
//! Outcome question info record built for the info API (node #115 0x2f17210, issue 3920).
//!
//! The body fixes the layout and the order of the work, not the names. Names follow the outcome question
//! rows of RE-007-i3920-dex-registry-outcome-encoders; the map's key and value types are not fixed by this body
//! (it only calls the map's out-of-line clone_subtree).
use std::collections::BTreeMap;
use std::num::NonZeroU64;

/// An 8-byte id with a niche. The node places both ids before the map, which rustc does only when they carry a
/// niche and the map does not; a reference would compile to the same body.
pub type Id = NonZeroU64;

/// The value of the 96-byte IndexMap buckets the info-api callers look up (80 bytes: two Strings, an id and a map).
pub struct QuestionState {
    pub name: String,
    pub description: String,
    pub fallback_outcome: Id,
    pub named_outcomes: BTreeMap<u64, u64>,
}

/// Declaration order fixes the order of the stores (map, key, name, description, id); rustc moves the two
/// Strings and then the two ids ahead of the map in memory: name 0x0, description 0x18, question 0x30,
/// fallback_outcome 0x38, named_outcomes 0x40. The info-api destructor at 0x29e1400 drops exactly this layout.
pub struct QuestionInfo {
    pub named_outcomes: BTreeMap<u64, u64>,
    pub question: Id,
    pub name: String,
    pub description: String,
    pub fallback_outcome: Id,
}

/// Called through the GOT from the info-api handler 0x2a3a2c0 (twice), so it lives in another crate.
/// The fallback id is read first, before the two String clones, as the node does.
#[inline(never)]
pub fn question_info(question: Id, q: &QuestionState) -> QuestionInfo {
    QuestionInfo {
        fallback_outcome: q.fallback_outcome,
        name: q.name.clone(),
        description: q.description.clone(),
        question,
        named_outcomes: q.named_outcomes.clone(),
    }
}

/// What an id names, without the row.
pub enum Kind {
    Outcome(u64),
    Question(u64),
}

/// Name and description of an outcome or question id.
pub struct Named {
    pub kind: Kind,
    pub name: String,
    pub description: String,
}

/// Node 0x2f173b0: resolve the id, then clone the row texts. Called through the GOT from info-api 0x2a3ceb0.
/// The kind is computed before the texts: the node copies tag and id as one value and then clones per variant.
#[inline(never)]
pub fn named(id: u64, questions: &alt_u::Questions, outcomes: &alt_u::Outcomes) -> Result<Option<Named>, alt_u::L1Error> {
    use alt_u::Found;
    let found = alt_u::lookup(id, outcomes, questions)?;
    let kind = match found {
        Found::Outcome(id, _) => Kind::Outcome(id),
        Found::Question(id, _) => Kind::Question(id),
        Found::Unknown => return Ok(None),
    };
    Ok(Some(match found {
        Found::Outcome(_, row) => Named { kind, name: row.name.clone(), description: row.description.clone() },
        Found::Question(_, row) => Named { kind, name: row.name.clone(), description: row.description.clone() },
        Found::Unknown => unreachable!(),
    }))
}

/// Keeps the functions and their out-of-line helpers in the binary.
pub fn exercise_all(b: &[u8]) {
    let one = Id::try_from(1u64).unwrap();
    let s = QuestionState {
        name: String::from_utf8_lossy(b).into_owned(),
        description: String::new(),
        fallback_outcome: one,
        named_outcomes: BTreeMap::new(),
    };
    let f: fn(Id, &QuestionState) -> QuestionInfo = std::hint::black_box(question_info);
    let i = f(one, &s);
    println!("{} {} {} {}", i.name, i.description, i.named_outcomes.len(), i.question == i.fallback_outcome);
    let qs = alt_u::Questions { rows: Vec::new() };
    let os = alt_u::Outcomes { rows: Vec::new() };
    let g: fn(u64, &alt_u::Questions, &alt_u::Outcomes) -> Result<Option<Named>, alt_u::L1Error> = std::hint::black_box(named);
    if let Ok(Some(n)) = g(b.len() as u64, &qs, &os) {
        println!("{} {}", n.name, n.description);
    }
}
