use action_dispatch::{
    action_wire::replay::BlockClock,
    aliases::{AliasRow, AliasTable, Overrides},
    callers::{CallerState, PendingQueue, QueuedReply, StreamAction, WrappedAction, WrappedReply},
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
        let key = (due.date, due.seconds, due.nanos);
        let prior = StreamAction {
            user: OWNER,
            action: ActionView::inline(ACTION),
            expires_after: None,
            metadata: [1; 16],
            conversion: 0,
            context: None,
        };
        let mut pending = PendingQueue {
            counts: BTreeMap::from([(USER, n(2))]),
            total: n(3),
            buckets: BTreeMap::from([(key, vec![prior; n(4) as usize])]),
        };
        let reply = enqueue(&mut caller, &mut pending, n(15)).unwrap();
        assert_eq!(pending.counts, BTreeMap::from([(USER, n(5))]));
        assert_eq!(pending.total, n(6));
        let rows = &pending.buckets[&key];
        assert_eq!(rows.len() as u64, n(7));
        assert!(rows[..rows.len() - 1].iter().all(|r| r.user == OWNER));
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
    assert!(pending.buckets.is_empty());
    assert_eq!(pending.total, 0);
    assert_eq!(caller.usage[&USER].weight, 4);
    enqueue(&mut caller, &mut pending, 8250).unwrap();
    assert_eq!(pending.counts[&USER], 1);
}
