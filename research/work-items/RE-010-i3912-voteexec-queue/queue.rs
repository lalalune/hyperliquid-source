//! Queue consumed by VoteGlobal EE. The field names are layout descriptions.
//! The declaration order follows the two target root visitors.
#![forbid(unsafe_code)]
use bytes::Bytes;
use std::collections::VecDeque;

pub type Address = [u8; 20];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Details {
    pub key: [u8; 32],
    pub small: u32,
    pub first: u64,
    pub second: u64,
    pub data: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub number: u64,
    pub a: Address,
    pub b: Address,
    pub words: [u64; 4],
    pub c: Address,
    pub details: Option<Details>,
}

/// State offset 0x3748 in the first two executors and 0x42b8 in the third.
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Queues {
    pub retained: Vec<Item>,
    pub pending: VecDeque<Item>,
}

impl Queues {
    /// The caller returns success on an empty queue or either decision.
    pub fn apply_ee(&mut self, discard: bool) {
        if let Some(mut item) = self.pending.pop_front() {
            if !discard {
                item.details = None;
                append(&mut self.retained, item);
            }
        }
    }
}

#[inline(never)]
pub fn append(out: &mut Vec<Item>, item: Item) {
    out.push(item);
}

/// Both collections are cloned by the surrounding state snapshot.
pub fn snapshot(queues: &Queues) -> Queues {
    queues.clone()
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(size_of::<Item>() == 192 && align_of::<Item>() == 8);
    assert!(offset_of!(Item, number) == 0x20);
    assert!(offset_of!(Item, a) == 0x80);
    assert!(offset_of!(Item, b) == 0x94);
    assert!(offset_of!(Item, words) == 0);
    assert!(offset_of!(Item, c) == 0xa8);
    assert!(offset_of!(Item, details) == 0x28);
    assert!(size_of::<Option<Details>>() == 88);
    assert!(offset_of!(Details, key) == 0x20);
    assert!(offset_of!(Details, small) == 0x50);
    assert!(offset_of!(Details, first) == 0x40);
    assert!(offset_of!(Details, second) == 0x48);
    assert!(offset_of!(Details, data) == 0);
    assert!(offset_of!(Queues, pending) == 24);
};

#[cfg(test)]
mod tests {
    use super::*;

    fn item(number: u64, data: Option<Bytes>) -> Item {
        Item {
            number,
            a: [1; 20],
            b: [2; 20],
            c: [3; 20],
            words: [4, 5, 6, 7],
            details: data.map(|bytes| Details {
                key: [8; 32],
                small: 9,
                first: 10,
                second: 11,
                data: bytes,
            }),
        }
    }

    #[test]
    fn empty_is_success_and_changes_nothing() {
        let mut q = Queues {
            retained: vec![item(17, None)],
            pending: VecDeque::new(),
        };
        for discard in [false, true] {
            let before = snapshot(&q);
            q.apply_ee(discard);
            assert_eq!(before, q);
        }
    }

    #[test]
    fn one_decision_per_record_across_wrap_and_growth() {
        let mut pending = VecDeque::with_capacity(4);
        for i in 0..4 {
            pending.push_back(item(i, Some(Bytes::from_static(b"old"))));
        }
        for i in 0..2 {
            assert_eq!(pending.pop_front().unwrap().number, i);
        }
        pending.push_back(item(4, None));
        pending.push_back(item(5, Some(Bytes::from(vec![9, 10]))));
        assert!(!pending.as_slices().1.is_empty());
        let mut q = Queues {
            retained: Vec::new(),
            pending,
        };
        let before = snapshot(&q);
        q.apply_ee(true);
        assert_eq!(q.pending.front().unwrap().number, 3);
        assert!(q.retained.is_empty());
        q.apply_ee(false);
        assert_eq!(q.retained, [item(3, None)]);
        q.apply_ee(false);
        assert_eq!(q.retained, [item(3, None), item(4, None)]);
        q.apply_ee(true);
        assert!(q.pending.is_empty());
        assert_eq!(q.retained.len(), 2);
        assert_eq!(before.pending.len(), 4);
        assert_eq!(
            before.pending[3].details.as_ref().unwrap().data.as_ref(),
            &[9, 10]
        );
    }

    #[test]
    fn dropping_optional_payload_releases_the_last_other_handle() {
        let mut data = Vec::with_capacity(16);
        data.extend_from_slice(b"shared");
        let original = Bytes::from(data);
        for discard in [false, true] {
            let mut q = Queues {
                retained: Vec::new(),
                pending: VecDeque::from([item(42, Some(original.clone()))]),
            };
            assert!(!original.is_unique());
            q.apply_ee(discard);
            assert!(original.is_unique());
            assert_eq!(q.retained.len(), usize::from(!discard));
            assert!(q.retained.iter().all(|i| i.details.is_none()));
        }
    }

    #[test]
    fn each_live_entry_is_cloned_and_the_copies_are_independent() {
        let mut q = Queues {
            retained: vec![],
            pending: VecDeque::new(),
        };
        for len in 0..130 {
            let v = match len % 4 {
                0 => None,
                1 => Some(Bytes::from_static(b"fixture")),
                2 => Some(Bytes::from(vec![len; 7])),
                _ => Some(bytes::BytesMut::from(&[len; 12][..]).freeze()),
            };
            q.pending.push_back(item(len.into(), v));
            let saved = snapshot(&q);
            let mut fork = snapshot(&q);
            fork.apply_ee(false);
            assert_eq!(fork.pending.len(), usize::from(len));
            assert_eq!(q, saved);
        }
    }
}
