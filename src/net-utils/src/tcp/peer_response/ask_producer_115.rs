//! RE-012 #3911: compare `peers_to_ask` and `ask_peers` with the 21 runs of
//! the #115 producer 0x5b311b0 under tools/x86_115.py.
//!
//! Vectors: research/work-items/RE-012-i3911-peer-ask-producer/vectors.tsv,
//! derived from artifacts/node/115/hl-node (SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//! Each label stands for a distinct 20-byte record; `S` is the excluded one
//! and `S0`..`S19` differ from it in one byte, which #115 does not exclude.
//! Compared: the selected records in order, for every row through
//! `peers_to_ask` with the row's limit, and for the rows with the caller's
//! limit 2 through `ask_peers` (one unpolled ask per selected record, in
//! order, and `None` exactly when #115 returns an empty vector).
use super::*;
use std::{cell::RefCell, path::PathBuf, rc::Rc};

const VECTORS: &str = "../../research/work-items/RE-012-i3911-peer-ask-producer/vectors.tsv";

fn split(field: &str) -> Vec<String> {
    if field.is_empty() {
        vec![]
    } else {
        field.split(',').map(str::to_owned).collect()
    }
}

struct Ask {
    peer: String,
    polls: Rc<RefCell<usize>>,
}

impl Future for Ask {
    type Output = Result<Vec<String>, PeerReply<String>>;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        *self.polls.borrow_mut() += 1;
        Poll::Ready(Ok(vec![self.peer.clone()]))
    }
}

#[test]
fn peers_to_ask_matches_the_115_producer() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(VECTORS);
    let text = std::fs::read_to_string(path).expect("vectors");
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("case\tinput\tlimit\tinput_cap\tproduced\tout_cap\tfutures_ok\tallocs\tfrees\tgrows")
    );
    let own = "S".to_owned();
    let (mut rows, mut asked_rows) = (0, 0);
    for line in lines {
        let row: Vec<&str> = line.split('\t').collect();
        let (name, input, produced) = (row[0], split(row[1]), split(row[4]));
        let limit: usize = row[2].parse().expect("limit");
        assert_eq!(row[6], "yes", "case {name}: every future holds its captures");
        assert_eq!(peers_to_ask(input.clone(), &own, limit), produced, "case {name}");
        rows += 1;
        if limit != PEERS_ASKED {
            continue;
        }
        let asked = Rc::new(RefCell::new(Vec::new()));
        let polls = Rc::new(RefCell::new(0));
        let select = ask_peers(input, &own, |peer: String| {
            asked.borrow_mut().push(peer.clone());
            Ask { peer, polls: polls.clone() }
        });
        assert_eq!(*asked.borrow(), produced, "case {name}: asks in order");
        assert_eq!(*polls.borrow(), 0, "case {name}: asks are built unpolled");
        match select {
            None => assert!(produced.is_empty(), "case {name}"),
            Some(mut select) => {
                assert!(!produced.is_empty(), "case {name}");
                let mut cx = Context::from_waker(std::task::Waker::noop());
                match Pin::new(&mut select).poll(&mut cx) {
                    Poll::Ready(Ok((items, rest))) => {
                        assert_eq!(items, vec![produced[0].clone()], "case {name}");
                        assert_eq!(rest.len(), produced.len() - 1, "case {name}");
                    }
                    _ => panic!("case {name}: the first ask answers"),
                }
            }
        }
        asked_rows += 1;
    }
    assert_eq!((rows, asked_rows), (21, 17));
}
