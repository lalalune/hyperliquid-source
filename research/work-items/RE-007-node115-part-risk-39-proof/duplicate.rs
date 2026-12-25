#[path = "../../../src/node115-risk-question-add/src/main.rs"]
mod question;
use indexmap::IndexMap;
use question::{add_outcome, other_question, Book};

#[test]
fn duplicate_still_replaces_reverse_mapping_and_returns_snapshot() {
    let mut book = Book {
        ids: IndexMap::new(),
        ids2: IndexMap::new(),
        rows: IndexMap::new(),
        questions: IndexMap::new(),
    };
    for id in [7, 8] {
        other_question(&mut book, id);
    }
    let key = u64::MAX;
    let first = add_outcome(&mut book, 7, key).ok().unwrap();
    add_outcome(&mut book, 8, key).ok().unwrap();
    assert_eq!(book.ids2.get(&key), Some(&8));
    assert!(book.questions[&7].outcomes.contains(&key));

    let mut again = add_outcome(&mut book, 7, key).ok().unwrap();
    assert_eq!(book.ids2.get(&key), Some(&7));
    assert_eq!(book.ids2.len(), 1);
    assert_eq!(again.outcomes, first.outcomes);
    assert!(again.outcomes.remove(&key));
    assert!(book.questions[&7].outcomes.contains(&key));
    assert!(book.questions[&8].outcomes.contains(&key));
}
