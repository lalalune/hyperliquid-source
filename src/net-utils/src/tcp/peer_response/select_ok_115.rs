//! RE-012 #3911: compare `first_peer_response` with the 17 single polls of
//! the #115 exchange caller 0x5862980 under tools/x86_115.py.
//!
//! Vectors: research/work-items/RE-012-i3911-peer-select-ok/vectors.tsv,
//! derived from artifacts/node/115/hl-node (SHA-256
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
//! The futures replay the same per-poll outcomes as `verify.py` (`CASES`).
//! Tags 0x13, 0x14 and 0x11 are `PeerReply::Error`, `Unconverted` and
//! `Undecoded`; the three cases with tags 0x10 and 0x20 have no `PeerReply`
//! variant and are not compared. The `frees` column (error strings the
//! replay saw freed) is not compared; every other column is, with
//! `inner_after` taken as the futures neither dropped nor returned.
use super::*;
use std::{
    cell::RefCell,
    collections::VecDeque,
    path::PathBuf,
    rc::Rc,
    task::{Context, Poll, Waker},
};

const VECTORS: &str = "../../research/work-items/RE-012-i3911-peer-select-ok/vectors.tsv";
const SKIPPED: [&str; 3] = ["err_0x20_string", "err_0x10_two_strings", "err_0x10_empty_strings"];

enum Step {
    Pending,
    Ok(usize),
    Err(PeerReply<usize>),
}

impl Clone for Step {
    fn clone(&self) -> Self {
        match self {
            Step::Pending => Step::Pending,
            Step::Ok(n) => Step::Ok(*n),
            Step::Err(PeerReply::Error(text)) => Step::Err(PeerReply::Error(text.clone())),
            Step::Err(PeerReply::Unconverted) => Step::Err(PeerReply::Unconverted),
            Step::Err(PeerReply::Undecoded) => Step::Err(PeerReply::Undecoded),
            Step::Err(PeerReply::Response(items)) => Step::Err(PeerReply::Response(items.clone())),
        }
    }
}

type Log = Rc<RefCell<Vec<usize>>>;

struct Scripted {
    id: usize,
    steps: VecDeque<Step>,
    polls: Log,
    drops: Log,
}

impl Future for Scripted {
    type Output = Result<Vec<usize>, PeerReply<usize>>;
    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        self.polls.borrow_mut().push(self.id);
        match self.steps.pop_front().expect("polled past its script") {
            Step::Pending => Poll::Pending,
            Step::Ok(n) => Poll::Ready(PeerReply::Response(vec![self.id; n]).into_result()),
            Step::Err(reply) => Poll::Ready(reply.into_result()),
        }
    }
}

impl Drop for Scripted {
    fn drop(&mut self) {
        self.drops.borrow_mut().push(self.id);
    }
}

fn err(text: &str) -> Step {
    Step::Err(PeerReply::Error(text.into()))
}

fn cases() -> Vec<(&'static str, Vec<Vec<Step>>)> {
    use Step::{Ok, Pending as P};
    let un = || Step::Err(PeerReply::Unconverted);
    let und = || Step::Err(PeerReply::Undecoded);
    vec![
        ("empty", vec![]),
        ("all_pending", vec![vec![P], vec![P], vec![P]]),
        ("first_ok", vec![vec![Ok(2)], vec![P], vec![P]]),
        ("second_ok", vec![vec![P], vec![Ok(1)], vec![P]]),
        ("last_ok", vec![vec![P], vec![P], vec![Ok(3)]]),
        ("err_then_ok", vec![vec![err("e0")], vec![Ok(2)], vec![P]]),
        ("err_then_pending", vec![vec![err("e0")], vec![P], vec![P]]),
        ("pending_err_ok", vec![vec![P, P], vec![un()], vec![Ok(1)]]),
        ("pending_err_pending", vec![vec![P, P], vec![und()], vec![P]]),
        ("all_err_last_wins", vec![vec![err("first")], vec![un()], vec![err("last")]]),
        ("all_err_last_untagged", vec![vec![err("first")], vec![und()]]),
        ("single_err", vec![vec![err("only")]]),
        ("single_ok_empty", vec![vec![Ok(0)]]),
        ("ok_after_two_errs", vec![vec![und()], vec![un()], vec![Ok(4)], vec![P]]),
    ]
}

fn join(ids: &[usize]) -> String {
    ids.iter().map(usize::to_string).collect::<Vec<_>>().join(",")
}

/// Poll once and render the replay's columns except `frees`.
fn run(name: &str, script: &[Vec<Step>]) -> Vec<String> {
    let polls: Log = Rc::default();
    let drops: Log = Rc::default();
    let futures = script.iter().enumerate().map(|(id, steps)| Scripted {
        id,
        steps: steps.iter().cloned().collect(),
        polls: polls.clone(),
        drops: drops.clone(),
    });
    let mut select = first_peer_response(futures);
    let mut cx = Context::from_waker(Waker::noop());
    let poll = Pin::new(&mut select).poll(&mut cx);
    let dropped = drops.borrow().clone();
    let (tag, from, len, rest, strings) = match &poll {
        Poll::Pending => ("0x2f", String::new(), String::new(), vec![], String::new()),
        Poll::Ready(Ok((items, rest))) => {
            assert!(items.iter().all(|&id| id == items[0]));
            let from = items.first().map_or_else(
                // an empty response: the only future not dropped earlier in the poll
                || dropped.last().unwrap().to_string(),
                |id| id.to_string(),
            );
            let rest: Vec<usize> = rest.iter().map(|f| f.id).collect();
            ("0x2e", from, items.len().to_string(), rest, String::new())
        }
        Poll::Ready(Err(PeerReply::Error(text))) => {
            ("0x13", String::new(), String::new(), vec![], text.clone())
        }
        Poll::Ready(Err(PeerReply::Unconverted)) => {
            ("0x14", String::new(), String::new(), vec![], String::new())
        }
        Poll::Ready(Err(PeerReply::Undecoded)) => {
            ("0x11", String::new(), String::new(), vec![], String::new())
        }
        Poll::Ready(Err(PeerReply::Response(_))) => unreachable!("a response is never an error"),
    };
    let inner: Vec<usize> = if matches!(poll, Poll::Pending) {
        (0..script.len()).filter(|id| !dropped.contains(id)).collect()
    } else {
        vec![]
    };
    let row = vec![
        name.into(),
        tag.into(),
        join(&polls.borrow()),
        join(&dropped),
        from,
        len,
        join(&rest),
        strings,
        join(&inner),
    ];
    drop(poll);
    drop(select);
    row
}

#[test]
fn first_peer_response_matches_the_115_select_ok_poll() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(VECTORS);
    let text = std::fs::read_to_string(path).expect("vectors");
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some("case\ttag\tpolls\tdrops\tresponse_from\tresponse_len\trest\terror_strings\tfrees\tinner_after")
    );
    let cases = cases();
    let mut compared = 0;
    for line in lines {
        let mut row: Vec<String> = line.split('\t').map(str::to_owned).collect();
        if SKIPPED.contains(&row[0].as_str()) {
            continue;
        }
        let (name, script) = cases.iter().find(|(n, _)| *n == row[0]).expect("case");
        row.remove(8); // frees
        assert_eq!(run(name, script), row, "case {name}");
        compared += 1;
    }
    assert_eq!(compared, cases.len());
}
