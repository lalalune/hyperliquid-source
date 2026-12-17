use action_dispatch::{
    action_wire::replay::BlockClock,
    aliases::{AliasRow, AliasTable, Overrides},
    callers::{CallerState, Preflight, TimingDecision, WrappedAction, WrappedResult},
    schedule_cancel::Volume,
    selection::{ActionView, Admission, DispatchError, HandlerContext, HandlerResult},
};
use std::collections::{BTreeMap, BTreeSet};

const USER: [u8; 20] = [1; 20];
const OWNER: [u8; 20] = [2; 20];

fn settings(seconds: f64) -> [u8; 64] {
    let mut config = [0; 64];
    config[40..48].copy_from_slice(&seconds.to_le_bytes());
    config
}

#[test]
fn target_clock_and_deadline_branches() {
    let mut cases = 0;
    for line in include_str!(
        "../../../research/work-items/RE-010-node115-router-callers/wrapped-handlers/cases.txt"
    )
    .lines()
    {
        let c: Vec<_> = line.split_whitespace().collect();
        let time = |at: usize| BlockClock {
            date: c[at].parse().unwrap(),
            seconds: c[at + 1].parse().unwrap(),
            nanos: c[at + 2].parse().unwrap(),
        };
        let input = Preflight {
            request: WrappedAction {
                user: USER,
                action: ActionView::inline(&[0x98, 0, 0, 0, 0, 0, 0, 0]),
                words: [c[4].parse().unwrap(), c[5].parse().unwrap()],
                context: None,
                flag: 0,
            },
            effective: OWNER,
            settings: settings(c[3].parse().unwrap()),
        };
        let expected = match c[6] {
            "direct" => TimingDecision::Direct,
            "deferred" => TimingDecision::Deferred(time(7)),
            "expired" => TimingDecision::Expired(time(7)),
            _ => panic!(),
        };
        assert_eq!(input.timing(time(0), 1.), Ok(expected), "{line}");
        cases += 1;
    }
    assert_eq!(cases, 360);
}

#[test]
fn wrapped_schedule_keeps_alias_and_original_distinct() {
    let clock = BlockClock {
        date: 0xf6401a,
        seconds: 8,
        nanos: 999999,
    };
    let mut caller = CallerState {
        sequence: Some(41),
        dispatch_count: 0,
        dispatch_active: false,
        clock,
        usage: BTreeMap::new(),
    };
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
        overrides: Overrides::Tree(&BTreeMap::from([(USER, [3; 20])])),
        restricted: &BTreeSet::from([USER, OWNER, [3; 20]]),
        selector: &Default::default(),
        state: &mut Default::default(),
        accounts: &mut Default::default(),
    };
    let mut updates = 0;
    let mut run = |millis: u64, deadline, scale, context| {
        let mut bytes = [0; 24];
        bytes[0] = 0x98;
        bytes[8] = 1;
        bytes[16..].copy_from_slice(&millis.to_le_bytes());
        let request = WrappedAction {
            user: USER,
            action: ActionView::inline(&bytes),
            words: [1, deadline],
            context,
            flag: 5,
        };
        let mut handler = HandlerContext::default();
        handler.cancel_volumes.spot.insert(
            USER,
            Volume {
                scaled: 100_000_000,
                raw: 0,
            },
        );
        match caller.wrapped_handled(
            request,
            settings(0.25),
            &mut gate,
            handler,
            |key, now| {
                updates += 1;
                assert_eq!((key, now), (OWNER, clock));
                scale
            },
            |_, _| panic!(),
            |_| -> () { panic!() },
        )? {
            WrappedResult::Handled(HandlerResult::Success) => Ok(None),
            WrappedResult::Deferred { input, due } => {
                assert_eq!(input.request.action.bytes, bytes);
                assert_eq!(
                    (input.request.user, input.effective, input.request.flag),
                    (USER, OWNER, 5)
                );
                Ok(Some(due))
            }
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(run(13001, 0, 0., None), Ok(None));
    assert_eq!(
        run(14000, 8249, 1., None),
        Err(DispatchError::Rejected(0xd0))
    );
    assert_eq!(
        run(15000, 8250, 1., None),
        Ok(Some(BlockClock {
            nanos: 250999999,
            ..clock
        }))
    );
    assert!(matches!(
        run(13000, 0, 1., Some([9; 32])),
        Err(DispatchError::Rejected(0x11b))
    ));
    assert_eq!(updates, 3);
    assert_eq!(
        (
            caller.sequence,
            caller.dispatch_count,
            caller.dispatch_active
        ),
        (Some(41), 1, false)
    );
    assert_eq!(caller.usage.len(), 1);
    assert_eq!(caller.usage[&USER].weight, 4);
    assert_eq!(caller.usage[&USER].last_charge, Some(clock));
    let entries = &gate.accounts.scheduled_cancels.entries;
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[&USER].deadline,
        action_dispatch::schedule_cancel::Moment::from_unix_millis(13001)
    );
}
