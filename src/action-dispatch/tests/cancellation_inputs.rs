use action_dispatch::accounts::cancellation_inputs::{Additional, Orders, Payload, Slot};
use std::collections::VecDeque;
use std::mem::{offset_of, size_of};

fn slot(tag: u32, reduce_only: u8, id: u64) -> Slot {
    Slot {
        tag,
        reduce_only,
        id,
        prefix: [0; 188],
        body: [0; 47],
        tail: [0; 3],
    }
}

#[test]
fn offsets_and_strides() {
    assert_eq!(size_of::<Orders>(), 88);
    assert_eq!(size_of::<Option<Orders>>(), 88);
    assert_eq!(offset_of!(Orders, first), 0);
    assert_eq!(offset_of!(Orders, additional), 32);
    assert_eq!(offset_of!(Orders, indices), 64);
    assert_eq!(size_of::<Slot>(), 272);
    assert_eq!(offset_of!(Slot, reduce_only), 192);
    assert_eq!(offset_of!(Slot, id), 240);
    assert_eq!(size_of::<(u64, Payload)>(), 224);
}

#[test]
fn stale_vacant_and_mode_sensitive_slots() {
    let slots = [
        slot(2, 0, 19),
        slot(0, 1, 21),
        slot(1, 0, 0),
        slot(1, 1, 3),
        slot(0, 2, 0),
    ];
    let orders = Orders {
        first: Default::default(),
        indices: [0, 1, 2, 3, 4, 5, usize::MAX].into(),
        additional: Additional::Tree(
            [
                (u64::MAX, Payload::Inline(Default::default(), 0)),
                (3, Payload::Inline(Default::default(), 0)),
            ]
            .into(),
        ),
    };
    for mode in [0, 1, 256, u32::MAX] {
        let mut out = vec![];
        orders.candidates(&slots, mode, |id| out.push(id));
        if mode == 0 {
            assert_eq!(out, [0, 0])
        } else {
            assert_eq!(out, [21, 0, 3, 0, 3, u64::MAX])
        }
    }
}

#[test]
fn two_spans_empty_and_full() {
    let mut ring = VecDeque::with_capacity(8);
    for n in 0..24 {
        if ring.len() == 8 {
            ring.pop_front();
        }
        ring.push_back((n, Payload::Shifted(Default::default())));
        if n == 11 {
            assert_eq!(ring.as_slices().1.len(), 4)
        }
        let orders = Orders {
            first: Default::default(),
            indices: Default::default(),
            additional: Additional::Deque(ring),
        };
        let mut out = vec![];
        orders.candidates(&[], 0, |_| panic!());
        orders.candidates(&[], 1, |id| out.push(id));
        assert_eq!(out, (n.saturating_sub(7)..=n).collect::<Vec<_>>());
        let Additional::Deque(rows) = orders.additional else {
            unreachable!()
        };
        ring = rows;
    }
}
