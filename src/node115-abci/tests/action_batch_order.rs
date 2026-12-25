use node115_abci::actions::{
    ActionMembership, ActionState, BatchAction, ItemResult, PreparedAction,
};
use node115_abci::state::ACTION_SUCCESS_CODE;
use std::cell::RefCell;

struct Action<'a> {
    id: u8,
    trace: &'a RefCell<Vec<u8>>,
}

impl BatchAction for Action<'_> {
    fn kind(&self) -> u32 {
        self.trace.borrow_mut().push(self.id);
        match self.id % 4 {
            0 => 0x1_0086, // low word alone does not select the first bucket
            1 => 0x89,
            2 => 0x86,
            _ => 0x94,
        }
    }

    fn is_cancel(&self) -> bool {
        assert_ne!(self.id % 4, 2);
        self.id % 4 == 1
    }

    fn is_alo_only(&self) -> bool {
        assert_ne!(self.id % 4, 1);
        self.id % 4 == 3
    }
}

fn row(id: u8, trace: &RefCell<Vec<u8>>) -> PreparedAction<Action<'_>> {
    PreparedAction {
        tag: ACTION_SUCCESS_CODE,
        inline: [id; 20],
        descriptor: [0; 20],
        payload: Action { id, trace },
    }
}

#[test]
fn stable_buckets_on_both_sides_of_the_native_sort_threshold() {
    let expected = [
        2, 6, 10, 14, 18, 3, 7, 11, 15, 19, 1, 5, 9, 13, 17, 0, 4, 8, 12, 16, 20,
    ];
    for n in [0, 1, 2, 20, 21] {
        let trace = RefCell::new(Vec::new());
        let rows: Vec<_> = (0..n).map(|i| row(i, &trace)).collect();
        let mut s = ActionState {
            index_tag: 1,
            index: 7,
            ..Default::default()
        };
        let mut calls = Vec::new();
        let out = s.execute_batch(
            true,
            &rows,
            &ActionMembership::default(),
            |_| 1,
            |_, item| {
                if item.is_none() {
                    assert!(trace.borrow().is_empty());
                }
                ACTION_SUCCESS_CODE
            },
            |state, item| {
                assert_eq!(trace.borrow().len(), n as usize);
                assert_eq!(state.index, 7 + calls.len() as u64);
                calls.push(item.id);
                item.id
            },
        );
        assert_eq!(out.precheck, Some(ACTION_SUCCESS_CODE));
        assert_eq!(
            calls,
            expected.into_iter().filter(|&i| i < n).collect::<Vec<_>>()
        );
        for (i, result) in out.items.iter().enumerate() {
            assert_eq!(result, &ItemResult::Continued(i as u8));
            assert_eq!(out.reply_keys[i], Some([i as u8; 20]));
        }
        assert_eq!(out.items.len(), rows.len());
        assert_eq!(s.index, 7 + u64::from(n));
    }
}

#[test]
fn refusal_and_input_errors_keep_partition_and_counter_effects() {
    for (gate, tag) in [(false, 0x1a2), (true, 0x19), (true, 0x1a2)] {
        let trace = RefCell::new(Vec::new());
        let mut rows = [0, 1, 2, 3, 4, 5].map(|id| row(id, &trace));
        rows[2].tag = 0x1a1;
        rows[4].tag = 0x1a3;
        let mut s = ActionState::default();
        let out = s.execute_batch(
            gate,
            &rows,
            &ActionMembership::default(),
            |key| u8::from(key[0] != 1),
            |_, _| tag,
            |state, _| state.index,
        );
        assert_eq!(*trace.borrow(), [0, 1, 2, 3]);
        assert_eq!(out.precheck, gate.then_some(tag));
        assert_eq!(s.index, 4);
        if gate && tag == ACTION_SUCCESS_CODE {
            use ItemResult::*;
            assert_eq!(
                out.items,
                [
                    Continued(3),
                    Rejected(0x36),
                    InputVariant(0x1a1),
                    Continued(1)
                ]
            );
            assert_eq!(
                out.reply_keys,
                [Some([0; 20]), Some([1; 20]), None, Some([3; 20])]
            );
            assert_eq!((s.checks, s.successful_checks), (3, 3));
        } else {
            assert_eq!(out.items.len(), 4);
            assert!(out.items.iter().all(|r| *r == ItemResult::Rejected(0xc6)));
            assert_eq!(out.reply_keys, [None; 4]);
            assert_eq!((s.checks, s.successful_checks), (u64::from(gate), 0));
        }
    }
}
