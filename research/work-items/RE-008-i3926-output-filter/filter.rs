// SPDX-License-Identifier: MIT
//! Offline Rust layout probe for the event-loop output filter. No IO.
#![forbid(unsafe_code)]

#[repr(C)]
pub struct State {
    // Test seam for the opaque membership operation, not a recovered state field.
    query: fn(&State, u64) -> bool,
    prefix: [u64; 111],
    round: u64,
}

#[repr(C)]
pub struct Proof {
    storage: Option<Vec<Box<dyn Send>>>,
    prefix: [u64; 5],
    round: u64,
}

pub enum Justification {
    Timeout(Proof, [u64; 9]),
    Direct(Proof),
}

#[repr(C)]
pub struct Block {
    rows: Vec<Box<dyn Send>>,
    timeout: Justification,
    extra: Option<Proof>,
    tail: [u64; 17],
}

#[repr(C)]
pub struct At<const N: usize> {
    prefix: [u64; N],
    round: u64,
}

pub enum Message {
    Proposal(Block),
    Unchecked0,
    Vote1(At<8>),
    Vote2(At<8>),
    Vote3(At<8>),
    Timeout(At<15>),
    Certificate(At<9>),
    Current,
    Unchecked7,
}

impl Message {
    fn stake_round<'a>(&'a self, state: &'a State) -> Option<&'a u64> {
        match self {
            Self::Unchecked0 | Self::Unchecked7 => None,
            Self::Vote1(v) => Some(&v.round),
            Self::Vote2(v) => Some(&v.round),
            Self::Vote3(v) => Some(&v.round),
            Self::Timeout(v) => Some(&v.round),
            Self::Certificate(v) => Some(&v.round),
            Self::Current => Some(&state.round),
            Self::Proposal(b) => Some(
                &match &b.timeout {
                    Justification::Direct(qc) => qc,
                    Justification::Timeout(tc, _) => b.extra.as_ref().unwrap_or(tc),
                }
                .round,
            ),
        }
    }
}

#[cfg(test)]
thread_local! {
 static FAIL_ON:std::cell::Cell<Option<u64>>=const{std::cell::Cell::new(None)};
 static MEMBERSHIP:std::cell::Cell<Option<bool>>=const{std::cell::Cell::new(None)};
 static ASKED:std::cell::RefCell<Vec<u64>>=const{std::cell::RefCell::new(Vec::new())};
}

// Stub for the out-of-line query. This model tests how its answer is used.
#[inline(never)]
fn member(state: &State, round: u64) -> bool {
    #[cfg(test)]
    {
        ASKED.with_borrow_mut(|calls| calls.push(round));
        if FAIL_ON.get() == Some(round) {
            panic!("synthetic membership interruption");
        }
        if let Some(answer) = MEMBERSHIP.get() {
            return answer;
        }
    }
    (state.query)(state, round)
}
#[inline(never)]
pub fn filter(messages: &mut Vec<Message>, state: &State) {
    messages.retain(|msg| {
        let Some(&round) = msg.stake_round(state) else {
            return true;
        };
        let keep = member(state, round);
        if !keep {
            support::touch();
        }
        keep
    });
}
#[used]
static KEEP: fn(&mut Vec<Message>, &State) = filter;

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Proof>() == 72);
    assert!(size_of::<Message>() == 0x178);
    assert!(size_of::<Block>() == 0x178);
    assert!(size_of::<Justification>() == 0x90);
    assert!(offset_of!(Block, timeout) == 0x18);
    assert!(offset_of!(Block, extra) == 0xa8);
    assert!(offset_of!(Proof, round) == 0x40);
    assert!(offset_of!(State, round) == 0x380);
};

#[cfg(test)]
mod tests {
    use super::*;
    fn query_fixture(state: &State, round: u64) -> bool {
        state.round == round
    }
    fn at<const N: usize>(o: u64) -> At<N> {
        At {
            prefix: [0; N],
            round: o,
        }
    }
    fn proof(round: u64) -> Proof {
        Proof {
            storage: None,
            prefix: [0; 5],
            round,
        }
    }
    fn mixed() -> Vec<Message> {
        use Message::*;
        let block = |timeout, extra| {
            Proposal(Block {
                rows: vec![],
                timeout,
                extra,
                tail: [0; 17],
            })
        };
        vec![
            block(Justification::Direct(proof(0x60)), None),
            block(Justification::Timeout(proof(0x58), [0; 9]), None),
            block(
                Justification::Timeout(proof(0x58), [0; 9]),
                Some(proof(0xe8)),
            ),
            block(Justification::Direct(proof(0x60)), Some(proof(0xe8))),
            Unchecked0,
            Vote1(at(0x48)),
            Vote2(at(0x48)),
            Vote3(at(0x48)),
            Timeout(at(0x80)),
            Certificate(at(0x50)),
            Current,
            Unchecked7,
        ]
    }
    #[test]
    fn all_rounds() {
        let state = State {
            query: query_fixture,
            prefix: [0; 111],
            round: 0x380,
        };
        let list = mixed();
        let actual: Vec<_> = list
            .iter()
            .map(|m| m.stake_round(&state).copied())
            .collect();
        assert_eq!(
            actual,
            [
                Some(0x60),
                Some(0x58),
                Some(0xe8),
                Some(0x60),
                None,
                Some(0x48),
                Some(0x48),
                Some(0x48),
                Some(0x80),
                Some(0x50),
                Some(0x380),
                None
            ]
        );
    }
    #[test]
    fn field_addresses_match_recorded_offsets() {
        let state = State {
            query: query_fixture,
            prefix: [0; 111],
            round: 0x380,
        };
        let list = mixed();
        let table = include_str!("../RE-008-node115-consensus-event-loop/filter.tsv");
        let mut count = 0;
        for (i, line) in table.lines().skip(1).enumerate() {
            let mut fields = line.split('\t');
            let name = fields.next().unwrap();
            let location = fields.next().unwrap();
            let has_stake = fields.next().unwrap() == "yes";
            let kept: usize = fields.next().unwrap().parse().unwrap();
            let row = &list[i % 12];
            let actual = row.stake_round(&state);
            if location == "-" {
                assert_eq!(actual, None, "{name}");
            } else {
                let (base, pos) = location.split_once("+0x").unwrap();
                let ptr = if base == "message" {
                    std::ptr::from_ref(row).addr()
                } else {
                    assert_eq!(base, "state");
                    std::ptr::from_ref(&state).addr()
                };
                let expected = usize::from_str_radix(pos, 16).unwrap();
                assert_eq!(
                    std::ptr::from_ref(actual.unwrap()).addr() - ptr,
                    expected,
                    "{name}"
                );
            }
            let mut batch: Vec<_> = (0..3).map(|_| mixed().swap_remove(i % 12)).collect();
            MEMBERSHIP.set(Some(has_stake));
            ASKED.with_borrow_mut(Vec::clear);
            filter(&mut batch, &state);
            MEMBERSHIP.set(None);
            assert_eq!(batch.len(), kept, "{name}");
            let expected = actual.map_or_else(Vec::new, |r| vec![*r; 3]);
            ASKED.with_borrow(|calls| assert_eq!(*calls, expected, "{name}"));
            count += 1;
        }
        assert_eq!(count, 24);
    }

    #[test]
    fn interrupted_after_removal_keeps_the_unexamined_suffix() {
        use Message::*;
        let state = State {
            query: query_fixture,
            prefix: [0; 111],
            round: 7,
        };
        let mut list = vec![
            Unchecked0,
            Vote1(at(3)),
            Vote2(at(7)),
            Vote3(at(9)),
            Timeout(at(11)),
            Unchecked7,
        ];
        ASKED.with_borrow_mut(Vec::clear);
        FAIL_ON.set(Some(9));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            filter(&mut list, &state);
        }));
        FAIL_ON.set(None);
        assert!(result.is_err());
        ASKED.with_borrow(|calls| assert_eq!(calls.as_slice(), [3, 7, 9]));
        assert!(matches!(
            &list[..],
            [Unchecked0, Vote2(_), Vote3(_), Timeout(_), Unchecked7]
        ));
    }

    #[test]
    fn interrupted_before_removal_preserves_the_input() {
        use Message::*;
        let state = State {
            query: query_fixture,
            prefix: [0; 111],
            round: 7,
        };
        let mut list = vec![Unchecked0, Vote1(at(7)), Vote2(at(9)), Unchecked7];
        ASKED.with_borrow_mut(Vec::clear);
        FAIL_ON.set(Some(9));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            filter(&mut list, &state);
        }));
        FAIL_ON.set(None);
        assert!(result.is_err());
        ASKED.with_borrow(|calls| assert_eq!(calls.as_slice(), [7, 9]));
        assert!(matches!(
            &list[..],
            [Unchecked0, Vote1(_), Vote2(_), Unchecked7]
        ));
    }

    struct InterruptedDrop(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for InterruptedDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            panic!("synthetic destructor interruption");
        }
    }

    #[test]
    fn rejected_message_is_not_moved_or_dropped_twice() {
        use Message::*;
        for after_hole in [false, true] {
            let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let state = State {
                query: query_fixture,
                prefix: [0; 111],
                round: 7,
            };
            let removed = Proposal(Block {
                rows: vec![Box::new(InterruptedDrop(count.clone()))],
                timeout: Justification::Direct(proof(11)),
                extra: None,
                tail: [0; 17],
            });
            let mut list = vec![Unchecked0];
            if after_hole {
                list.push(Vote1(at(9)));
            }
            list.extend([Vote2(at(7)), removed, Vote3(at(13)), Unchecked7]);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                filter(&mut list, &state);
            }));
            assert!(result.is_err());
            assert!(matches!(
                &list[..],
                [Unchecked0, Vote2(_), Vote3(_), Unchecked7]
            ));
            drop(list);
            assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn stable_removal() {
        let state = State {
            query: query_fixture,
            prefix: [0; 111],
            round: 0x48,
        };
        let mut list = mixed();
        filter(&mut list, &state);
        use Message::*;
        assert!(matches!(
            &list[..],
            [
                Unchecked0,
                Vote1(_),
                Vote2(_),
                Vote3(_),
                Current,
                Unchecked7
            ]
        ));
    }
}
