use exchange::{
    end_block::{
        EndBlockCheck, EndBlockInput, EndBlockRoute, QueuedAction, SystemSend, QUEUE_END,
        SYSTEM_SPOT_SEND,
    },
    orchestrator::Exchange,
    token_scaling::U256,
};

fn send(token: u64, amount: u64) -> SystemSend {
    SystemSend {
        context: [0xbc; 32],
        token,
        amount,
        recipient: [0x34; 20],
    }
}

fn queued(tag: u64) -> QueuedAction {
    QueuedAction {
        tag,
        payload: [0x9a; 232],
        sender: [0xab; 20],
        context: [0x56; 32],
    }
}

#[test]
fn held_amounts_and_increments_saturate_before_dispatch_and_latch_persists() {
    let mut ex = Exchange::new();
    ex.end_state.special_token = Some(4);
    ex.end_state.dispatch_count = u64::MAX;
    let inputs = EndBlockInput {
        sends: vec![
            send(0, u64::MAX),
            send(4, 5),
            send(0, 1),
            send(0, 0),
            send(0, 1),
        ],
        queued: vec![queued(0x99), queued(QUEUE_END), queued(0xbf)],
        increments: vec![([5; 20], 1), ([5; 20], u64::MAX)],
    };
    let result = ex.end_block_actions(
        inputs,
        |_, total| {
            assert_eq!(total, u64::MAX);
            EndBlockCheck::Latch
        },
        |ex, req| {
            let state = &ex.end_state;
            assert_eq!(state.held[&[0x34; 20]], u64::MAX);
            assert_eq!(state.accumulated[&[5; 20]], u64::MAX);
            assert_eq!(state.dispatch_count, u64::MAX);
            match req.route {
                EndBlockRoute::Direct(arm) => {
                    assert_eq!(arm.variant().variant_name, "SystemSpotSend");
                    assert_eq!(req.tag, SYSTEM_SPOT_SEND);
                    assert_eq!(req.sender, [0x22; 20]);
                    assert_eq!(
                        req.payload,
                        [&4u64.to_le_bytes()[..], &5u64.to_le_bytes(), &[0x34; 20]].concat()
                    );
                    assert!(state.dispatch_active);
                    assert_eq!(state.sequence, None);
                    11
                }
                EndBlockRoute::Wrapped { context } => {
                    assert_eq!(context, &[0x56; 32]);
                    assert_eq!(req.tag, 0x99);
                    assert_eq!(req.sender, [0xab; 20]);
                    assert_eq!(req.payload, [0x9a; 232]);
                    assert!(!state.dispatch_active);
                    assert_eq!(state.sequence, Some(1));
                    22
                }
            }
        },
    );
    assert_eq!(result.sum_overflows, 2);
    assert!(result.first_latch);
    assert_eq!(
        result.receipts.iter().map(|r| r.reply).collect::<Vec<_>>(),
        [11, 22]
    );
    assert_eq!(ex.end_state.sequence, Some(2));
    for check in [EndBlockCheck::Unchanged, EndBlockCheck::Latch] {
        let input = EndBlockInput {
            sends: vec![send(0, 9)],
            ..Default::default()
        };
        let result = ex.end_block_actions(input, |_, _| check, |_, _| panic!());
        assert!(!result.first_latch);
        assert!(result.receipts.is_empty());
    }
}

#[test]
fn token_suffix_is_big_endian_and_wrapper_reloads_the_sequence() {
    let mut ex = Exchange::new();
    ex.end_state.wrap_sends = true;
    let inputs = EndBlockInput {
        sends: vec![send(0x0102030405060708, 90)],
        ..Default::default()
    };
    ex.end_block_actions(
        inputs,
        |_, sum| {
            assert_eq!(sum, 0);
            EndBlockCheck::Unchanged
        },
        |ex, req| {
            let EndBlockRoute::Wrapped { context } = req.route else {
                panic!()
            };
            assert_eq!(context, &[0xbc; 32]);
            assert_eq!(
                req.sender,
                [0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]
            );
            assert_eq!(&req.payload[..8], &[8, 7, 6, 5, 4, 3, 2, 1]);
            ex.end_state.sequence = Some(u64::MAX);
        },
    );
    assert_eq!(ex.end_state.sequence, Some(u64::MAX));
    assert_eq!(ex.end_state.dispatch_count, 0);
}

#[test]
fn unsigned_high_water_comparison_propagates_borrow_across_four_words() {
    let mut ex = Exchange::new();
    let low = [u64::MAX, u64::MAX, u64::MAX, 0];
    let high = [0, 0, 0, 1];
    for (candidate, expected) in [(low, low), (high, high), (low, high), (high, high)] {
        ex.end_block_actions(
            Default::default(),
            |_, _| EndBlockCheck::Compare(U256(candidate)),
            |_, _| panic!(),
        );
        assert_eq!(ex.end_state.high_water, expected);
        assert_eq!(ex.end_state.sequence, None);
    }
}
