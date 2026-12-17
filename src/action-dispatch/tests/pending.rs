use action_dispatch::{
    action_wire::replay::BlockClock,
    aliases::{AliasRow, AliasTable, Overrides},
    callers::{CallerState, PendingQueue, QueuedReply, WrappedAction, WrappedReply},
    selection::{ActionView, Admission, DispatchError, HandlerContext},
};
use std::collections::{BTreeMap, BTreeSet};

const USER: [u8; 20] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
];
const OWNER: [u8; 20] = [99; 20];
const ACTION: &[u8] = &[0x98, 0, 0, 0, 0, 0, 0, 0];

fn caller(sequence: Option<u64>) -> CallerState {
    CallerState {
        sequence,
        clock: BlockClock {
            date: 0xf6401a,
            seconds: 8,
            nanos: 999999,
        },
        dispatch_active: false,
        dispatch_count: 0,
        usage: BTreeMap::new(),
    }
}

fn enqueue(
    caller: &mut CallerState,
    pending: &mut PendingQueue<'static>,
    deadline: u64,
) -> Result<QueuedReply, DispatchError> {
    let mut gate = Admission {
        aliases: AliasTable {
            rows: &[AliasRow {
                hash: 0,
                key: USER,
                target: OWNER,
            }],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        overrides: Overrides::Tree(&BTreeMap::new()),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut Default::default(),
        accounts: &mut Default::default(),
    };
    let mut settings = [0; 64];
    settings[40..48].copy_from_slice(&0.25f64.to_le_bytes());
    let request = WrappedAction {
        user: USER,
        action: ActionView::inline(ACTION),
        flag: 5,
        words: [1, deadline],
        context: None,
    };
    match caller.wrapped_queued(
        pending,
        987,
        request,
        settings,
        &mut gate,
        HandlerContext::default(),
        |key, _| {
            assert_eq!(key, OWNER);
            1.
        },
        |_, _| panic!(),
        |_| -> () { panic!() },
    )? {
        WrappedReply::Queued(reply) => Ok(reply),
        _ => panic!(),
    }
}

#[test]
fn pending_append_matches_target_stores() {
    let cases = include_str!(
        "../../../research/work-items/RE-010-node115-router-callers/pending-append/cases.txt"
    );
    assert_eq!(cases.lines().count(), 48);
    for case in cases.lines() {
        let c: Vec<_> = case.split_whitespace().collect();
        let n = |i: usize| c[i].parse::<u64>().unwrap();
        let mut caller = caller((n(0) != 0).then(|| n(1)));
        let due = BlockClock {
            date: n(11) as i32,
            seconds: n(12) as u32,
            nanos: n(13) as u32,
        };
        let mut pending = PendingQueue::default();
        for _ in 0..n(4) {
            enqueue(&mut caller, &mut pending, 9000).unwrap();
        }
        pending.counts.insert(USER, n(2));
        pending.total = n(3);
        let reply = enqueue(&mut caller, &mut pending, n(15)).unwrap();
        assert_eq!(pending.counts, BTreeMap::from([(USER, n(5))]));
        assert_eq!(pending.total, n(6));
        assert_eq!(pending.buckets().len(), 1);
        let rows = &pending.buckets()[0].rows;
        assert_eq!(rows.len() as u64, n(7));
        assert!(rows[..rows.len() - 1]
            .iter()
            .all(|r| r.expires_after == Some(9000)));
        assert_eq!(QueuedReply::TAG as u64, n(8));
        assert_eq!(reply.due, due);
        assert_eq!(reply.metadata[..8], n(9).to_le_bytes());
        assert_eq!(reply.metadata[8..], n(10).to_le_bytes());
        let row = rows.last().unwrap();
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(row.expires_after, (n(14) != 0).then(|| n(15)));
        assert_eq!(row.action.bytes, n(16).to_le_bytes());
        assert_eq!(hex(&row.metadata), c[17]);
        assert_eq!(hex(&row.user), c[18]);
        assert_eq!(row.conversion as u64, n(19));
        assert_eq!(row.context.is_some() as u64, n(20));
        assert_eq!(caller.dispatch_count, 0);
    }
}

#[test]
fn expiry_after_entry_before_append() {
    let mut caller = caller(None);
    let mut pending = PendingQueue::default();
    assert_eq!(
        enqueue(&mut caller, &mut pending, 8249),
        Err(DispatchError::Rejected(0xd0))
    );
    assert_eq!(pending.counts, BTreeMap::from([(USER, 0)]));
    assert!(pending.buckets().is_empty());
    assert_eq!(pending.total, 0);
    assert_eq!(caller.usage[&USER].weight, 4);
    enqueue(&mut caller, &mut pending, 8250).unwrap();
    assert_eq!(pending.counts[&USER], 1);
}

#[test]
fn equal_bucket_waits_then_dispatches_through_schedule_handler() {
    use action_dispatch::{
        callers::StreamReply,
        reply::SuccessReply,
        schedule_cancel::{Moment, Volume},
    };
    let mut caller = caller(Some(41));
    let mut pending = PendingQueue::default();
    let mut gate = Admission {
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        overrides: Overrides::Tree(&BTreeMap::new()),
        restricted: &BTreeSet::from([USER]),
        selector: &Default::default(),
        state: &mut Default::default(),
        accounts: &mut Default::default(),
    };
    let schedule = |t| {
        [0x98u64, 1, t]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect::<Vec<_>>()
    };
    let set = schedule(13252);
    let early = schedule(13251);
    for (id, action, deadline, delay) in [
        (1, &set, 9000, 0.5f64),
        (2, &set, 8251, 0.25),
        (3, &early, 8251, 0.25),
        (4, &set, 8250, 0.25),
    ] {
        let mut settings = [0; 64];
        settings[40..48].copy_from_slice(&delay.to_le_bytes());
        let result = caller
            .wrapped_queued(
                &mut pending,
                id,
                WrappedAction {
                    user: USER,
                    action: ActionView::inline(action),
                    flag: 0,
                    words: [1, deadline],
                    context: None,
                },
                settings,
                &mut gate,
                HandlerContext::default(),
                |_, _| 1.,
                |_, _| panic!(),
                |_| -> () { panic!() },
            )
            .unwrap();
        assert!(matches!(result, WrappedReply::Queued(_)));
    }
    caller.clock.nanos = 250999999;
    let dispatch =
        |caller: &mut CallerState, pending: &mut PendingQueue<'_>, gate: &mut Admission<'_>| {
            let mut context = HandlerContext::default();
            context.cancel_volumes.spot.insert(
                USER,
                Volume {
                    scaled: 100_000_000,
                    raw: 0,
                },
            );
            caller
                .dispatch_pending(
                    pending,
                    gate,
                    context,
                    |_, _| panic!(),
                    |_| -> () { panic!() },
                )
                .into_iter()
                .map(|r| (r.metadata[0], r.reply))
                .collect::<Vec<_>>()
        };
    assert!(dispatch(&mut caller, &mut pending, &mut gate).is_empty());
    assert_eq!((pending.total, pending.counts[&USER]), (4, 4));
    caller.clock.nanos += 1;
    let out = dispatch(&mut caller, &mut pending, &mut gate);
    assert_eq!(out.iter().map(|r| r.0).collect::<Vec<_>>(), [2, 3, 4]);
    assert_eq!(out[0].1, StreamReply::Success(SuccessReply::Default));
    for (index, expected) in [
        (
            1,
            "Scheduled cancel time too early, must be at least 5 seconds from now.",
        ),
        (2, "Action already expired"),
    ] {
        let StreamReply::Error(ref error) = out[index].1 else {
            panic!("{out:?}")
        };
        assert_eq!(error.text, expected);
    }
    assert_eq!(
        gate.accounts.scheduled_cancels.entries[&USER].deadline,
        Moment::from_unix_millis(13252)
    );
    assert_eq!(
        (
            caller.sequence,
            caller.dispatch_count,
            caller.usage[&USER].weight
        ),
        (Some(44), 2, 4)
    );
    assert_eq!((pending.total, pending.counts[&USER]), (1, 1));
    caller.clock.seconds = 9;
    assert_eq!(pending.extract_before(caller.clock).len(), 1);
    assert!(pending.counts.is_empty());
    assert_eq!(pending.total, 0);
}

#[test]
fn depleted_or_missing_counts_do_not_wrap() {
    for count in [Some(0), None] {
        let mut caller = caller(None);
        let mut pending = PendingQueue::default();
        enqueue(&mut caller, &mut pending, 9000).unwrap();
        pending.total = 0;
        pending.counts = count
            .map(|n| BTreeMap::from([(USER, n)]))
            .unwrap_or_default();
        caller.clock.seconds = 9;
        assert_eq!(pending.extract_before(caller.clock).len(), 1);
        assert!(pending.counts.is_empty());
        assert_eq!(pending.total, 0);
    }
}
