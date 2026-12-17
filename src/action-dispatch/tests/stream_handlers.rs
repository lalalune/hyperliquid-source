use action_dispatch::{
    action_wire::replay::BlockClock,
    aliases::{AliasTable, Overrides},
    callers::{CallerState, StreamAction, StreamReply},
    reply::SuccessReply,
    schedule_cancel::{Moment, Volume},
    selection::{ActionView, Admission, DispatchError, HandlerContext},
};
use std::collections::{BTreeMap, BTreeSet};

const USER: [u8; 20] = [1; 20];
const OWNER: [u8; 20] = [2; 20];

fn schedule(present: u64, millis: u64) -> Vec<u8> {
    [0x98, present, millis]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect()
}

#[test]
fn one_exchange_clock_drives_expiry_and_scheduling() {
    let status: Vec<u8> = 0x9du64.to_le_bytes().into_iter().chain(0..21).collect();
    let mut caller = CallerState {
        sequence: None,
        dispatch_count: 0,
        dispatch_active: false,
        clock: BlockClock {
            date: 0xf6401a,
            seconds: 8,
            nanos: 999_999,
        },
        usage: BTreeMap::new(),
    };
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, OWNER)])),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0, 0],
        },
        restricted: &BTreeSet::from([USER, OWNER]),
        selector: &Default::default(),
        state: &mut Default::default(),
        accounts: &mut Default::default(),
    };
    let mut context = HandlerContext::default();
    context.cancel_volumes.spot.insert(
        USER,
        Volume {
            scaled: 100_000_000,
            raw: 0,
        },
    );
    let set = schedule(1, 13001);
    let early = schedule(1, 13000);
    let clear = schedule(0, u64::MAX);
    let row = |user, data, expiry, flag, context| StreamAction {
        user,
        action: ActionView::inline(data),
        expires_after: expiry,
        conversion: flag,
        metadata: [flag; 16],
        context,
    };
    let mut out = vec![];
    caller.append_handled(
        [
            row(USER, &set, Some(8000), 0, None),
            row(USER, &clear, Some(7999), 1, None),
            row(USER, &early, None, 2, Some([9; 32])),
            row(OWNER, &set, None, 7, None),
        ],
        &mut out,
        &mut gate,
        context,
        |_, _| panic!("no resolver"),
        |_| -> () { panic!("unexpected continuation") },
    );
    assert_eq!(out.len(), 4);
    assert_eq!(out[0].reply, StreamReply::Success(SuccessReply::Default));
    for (i, text) in [
        (1, "Action already expired"),
        (
            2,
            "Scheduled cancel time too early, must be at least 5 seconds from now.",
        ),
    ] {
        let StreamReply::Error(error) = &out[i].reply else {
            panic!("{:?}", out[i].reply)
        };
        assert_eq!(error.text, text);
    }
    assert_eq!(out[2].context, Some([9; 32]));
    assert_eq!(out[3].metadata, [7; 16]);
    assert_eq!(
        out[3].reply,
        StreamReply::Unconverted {
            result: Err(DispatchError::ScheduleCancelVolume { reported_bits: 0 }),
            flag: 7,
        }
    );
    assert_eq!(caller.usage[&USER].weight, 4);
    assert_eq!(
        (
            caller.sequence,
            caller.dispatch_count,
            caller.dispatch_active
        ),
        (Some(4), 2, false)
    );
    assert_eq!(gate.accounts.scheduled_cancels.entries.len(), 1);
    let entries = &gate.accounts.scheduled_cancels.entries;
    assert_eq!(entries[&USER].deadline, Moment::from_unix_millis(13001));

    let unrestricted = BTreeSet::new();
    gate.restricted = &unrestricted;
    for line in include_str!(
        "../../../research/work-items/RE-010-node115-router-callers/stream-handlers/calendar.txt"
    )
    .lines()
    {
        let (packed, ordinal) = line.split_once(' ').unwrap();
        caller.clock.date = packed.parse().unwrap();
        let context = HandlerContext {
            now: action_dispatch::set_referrer::Moment::new(719_163, 1, 0),
            validators: BTreeSet::from([USER]),
            ..Default::default()
        };
        caller.append_handled(
            [row(USER, &status, None, 0, None)],
            &mut out,
            &mut gate,
            context,
            |_, _| panic!("no resolver"),
            |_| -> () { panic!("unexpected continuation") },
        );
        assert_eq!(
            out.last().unwrap().reply,
            StreamReply::Success(SuccessReply::Default)
        );
        let (time, payload) = gate.accounts.validator_status[&USER];
        assert_eq!(time.parts(), (ordinal.parse().unwrap(), 8, 999_999));
        assert_eq!(payload, std::array::from_fn(|i| i as u8));
        assert!(!gate.accounts.validator_status.contains_key(&OWNER));
    }
}

#[test]
fn filled_stream_replies_keep_partial_equality_and_wire_text() {
    use action_dispatch::reply::{response_json, OrderStatusReply};

    let vectors = include_str!(
        "../../../research/work-items/RE-010-node115-order-cancel-replies/quantity-vectors.tsv"
    );
    let mut nan_count = 0;
    for row in vectors.lines().skip(1) {
        let (bits, expected) = row.split_once('\t').unwrap();
        let value = f64::from_bits(u64::from_str_radix(bits, 16).unwrap());
        let reply = |size| {
            StreamReply::<()>::Success(SuccessReply::Order(vec![OrderStatusReply::Filled {
                total_size: size,
                average_price: 1.0,
                order_id: 0,
                client_order_id: None,
            }]))
        };
        let observed = reply(value);
        let nan = expected == "NaN";
        nan_count += usize::from(nan);
        assert_eq!(observed == reply(value), !nan, "{bits}");
        let StreamReply::Success(success) = observed else {
            unreachable!()
        };
        let json = response_json(Ok(&success)).unwrap();
        assert!(
            json.contains(&format!(r#""totalSz":"{expected}""#)),
            "{bits}"
        );
    }
    assert_eq!(nan_count, 2);
}
