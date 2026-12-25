// MIT. Only the two description paths of OutcomeDeploy, starting at the
// helper's local enable check. Rows are keyed by the synthetic IDs 1..=n.
use std::io::{self, BufRead};

fn apply(book: &mut Book, op: usize, id: u64, text: String) -> DescriptionResult {
    match op {
        4 => set_outcome_description(book, id, text),
        6 => set_question_description(book, id, text),
        _ => unreachable!(),
    }
}

fn fields(result: DescriptionResult) -> (u16, u64) {
    match result {
        DescriptionResult::Accepted => (0x1a2, 0),
        DescriptionResult::UnknownId => (0x155, 0),
        DescriptionResult::TooLong(Excess(_, n)) => (0x158, n as u64),
        DescriptionResult::Width(_) => unreachable!(),
    }
}

fn deploy(book: &mut Book, disabled: bool, op: usize, id: u64, input: &String) -> (u16, u64) {
    if disabled {
        return (0x193, 7);
    }
    match op {
        4 if !book.outcomes.contains_key(&id) => (0xfc, id),
        6 if !book.questions.contains_key(&id) => (0xfd, id),
        _ => fields(apply(book, op, id, input.clone())),
    }
}

fn sample([op, route, count, id, len, old_len]: [usize; 6]) -> (u16, u64, usize) {
    let mut book = Book {
        prefix: [0; 9],
        by_outcome: IndexMap::new(),
        outcomes: IndexMap::new(),
        questions: IndexMap::new(),
        tail: [0; 9],
        next: 0,
        gap: [0; 8],
        limit: 0,
    };
    let old = "o".repeat(old_len);
    for key in 1..=count as u64 {
        book.outcomes.insert(
            key,
            Outcome {
                name: String::new(),
                head: [0; 8],
                description: old.clone(),
                tail: [0; 4],
            },
        );
        book.questions.insert(
            key,
            Question {
                name: String::new(),
                description: old.clone(),
                fallback: 0,
                outcomes: BTreeSet::new(),
                settled: BTreeSet::new(),
                marker: Default::default(),
            },
        );
    }
    let input = "é".repeat(len / 2) + &"x".repeat(len % 2);
    let (tag, extra) = if route == 0 {
        fields(apply(&mut book, op, id as u64, input.clone()))
    } else {
        deploy(&mut book, route == 2, op, id as u64, &input)
    };
    let mut transferred = 0;
    for (kind, key, value) in book
        .outcomes
        .iter()
        .map(|(k, v)| (4, *k, &v.description))
        .chain(book.questions.iter().map(|(k, v)| (6, *k, &v.description)))
    {
        if kind == op && key == id as u64 && tag == 0x1a2 {
            assert_eq!(value, &input);
            assert!(len == 0 || value.as_ptr() != input.as_ptr());
            transferred = key as usize;
        } else {
            assert_eq!(value, &old);
        }
    }
    (tag, extra, transferred)
}

fn main() {
    for line in io::stdin().lock().lines() {
        let row: Vec<usize> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let (tag, extra, transferred) = sample(row.try_into().unwrap());
        println!("{tag} {extra} {transferred}");
    }
}
