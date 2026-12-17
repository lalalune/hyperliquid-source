#![forbid(unsafe_code)]
use std::collections::{BTreeSet, VecDeque};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub enum Voters<K> {
    Flat(VecDeque<K>),
    Tree(BTreeSet<K>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Key {
    pub block_number: u64,
    pub t: u64,
    pub event: Event,
    pub log_index: u64,
    pub tx_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub user: [u8; 20],
    pub usd: u64,
}

pub struct Decision {
    pub validators: Voters<[u8; 32]>,
    pub members: Voters<[u8; 20]>,
    pub report: Report,
}

// Fixture for the out-of-line vote insertion at 0x368d380. Only the return
// layout and the forwarding of six arguments belong to this comparison.
#[inline(never)]
fn insert_vote(
    next: &mut Option<Decision>,
    key: &Key,
    proposal: &Report,
    voter: usize,
    validators: usize,
    members: usize,
) -> Option<Decision> {
    std::hint::black_box((key, proposal, voter, validators, members));
    next.take()
}

#[inline(never)]
pub fn decide(
    next: &mut Option<Decision>,
    key: &Key,
    proposal: &Report,
    voter: usize,
    validators: usize,
    members: usize,
) -> Option<(Key, Report)> {
    insert_vote(next, key, proposal, voter, validators, members).map(|d| (*key, d.report))
}

// Keep the two instantiations of IntoIter::dying_next out of line.
#[inline(never)]
fn first_validator(set: BTreeSet<[u8; 32]>) -> Option<[u8; 32]> {
    set.into_iter().next()
}
#[inline(never)]
fn first_member(set: BTreeSet<[u8; 20]>) -> Option<[u8; 20]> {
    set.into_iter().next()
}

fn main() {
    std::hint::black_box((
        decide as *const (),
        first_member as *const (),
        first_validator as *const (),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn native_layout() {
        assert_eq!(offset_of!(Key, event), 56);
        assert_eq!(size_of::<Key>(), 64);
        assert_eq!(size_of::<Report>(), 32);
        assert_eq!(offset_of!(Decision, validators), 0);
        assert_eq!(offset_of!(Decision, members), 32);
        assert_eq!(offset_of!(Decision, report), 64);
        assert_eq!(size_of::<Option<Decision>>(), 96);
        assert_eq!(size_of::<Option<(Key, Report)>>(), 96);
    }

    fn set<const N: usize>(tree: bool) -> Voters<[u8; N]> {
        let keys = (0..=u8::MAX).map(|i| [i; N]);
        if tree {
            Voters::Tree(keys.collect())
        } else {
            Voters::Flat(keys.collect())
        }
    }

    #[test]
    fn forwards_original_key_and_decided_report_once() {
        let proposal = Report {
            user: [0; 20],
            usd: 0,
        };
        let report = Report {
            user: [255; 20],
            usd: u64::MAX,
        };
        for validators in [false, true] {
            for members in [false, true] {
                for event in [Event::Deposit, Event::RequestedValidatorSetUpdate] {
                    let key = Key {
                        block_number: u64::MAX,
                        t: 1,
                        event,
                        log_index: 2,
                        tx_hash: [42; 32],
                    };
                    let mut next = Some(Decision {
                        validators: set(validators),
                        members: set(members),
                        report,
                    });
                    assert_eq!(
                        decide(&mut next, &key, &proposal, 1, 2, 3),
                        Some((key, report))
                    );
                    assert_eq!(decide(&mut next, &key, &proposal, 1, 2, 3), None);
                }
            }
        }
    }
}
