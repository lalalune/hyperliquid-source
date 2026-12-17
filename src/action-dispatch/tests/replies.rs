//! RE-010 #3924. Error and success replies after the #115 central router.
use action_dispatch::{
    action_wire::{error_display::known_wire_error_text, replay::BlockClock, Address},
    aliases::{AliasTable, Overrides},
    callers::{CallerState, StreamAction},
    checks::{DexState, TradingState},
    reply::{
        error_reply, error_reply_class, public_error_code, response_json, static_error_reply,
        ErrorReply, ErrorReplyClass, OrderStatusReply, SuccessReply, DEFAULT_REPLY_TAG,
        MASKED_PREFIX, ORDER_STATUS_NAMES, SUCCESS_TYPE_NAMES,
    },
    selection::{
        ActionView, Admission,
        DispatchError::{self, Rejected},
        HandlerContext, HandlerResult,
    },
    set_referrer::Moment,
};
use std::collections::{BTreeMap, BTreeSet};

const CLASSES: &str =
    include_str!("../../../research/work-items/RE-010-node115-action-error-replies/classes.tsv");
const SUCCESS_ARMS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-action-error-replies/success-arms.tsv"
);
const WIRE: &str =
    include_str!("../../../research/work-items/RE-010-node115-order-cancel-replies/wire.tsv");
const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-order-cancel-replies/json-vectors.tsv"
);
const USER: Address = [1; 20];
const ALIAS: Address = [2; 20];
const OTHER: Address = [3; 20];
const SET_REFERRER: usize = 26;
const REGISTER_REFERRER: usize = 15;

fn reply(tag: u16, flag: u8) -> (String, bool) {
    let r = static_error_reply(tag, flag).unwrap();
    (r.text, r.forces_static_config)
}

#[test]
fn all_418_tags_follow_the_converter_tables() {
    let mut counts = [0; 3];
    for (i, line) in CLASSES.lines().skip(1).enumerate() {
        let v: Vec<_> = line.split('\t').collect();
        let tag: u16 = v[0].parse().unwrap();
        assert_eq!(usize::from(tag), i);
        let class = match v[1] {
            "display" => ErrorReplyClass::Display,
            "display_flagged" => ErrorReplyClass::DisplayFlagged,
            "masked" => ErrorReplyClass::Masked,
            other => panic!("class {other}"),
        };
        counts[class as usize] += 1;
        assert_eq!(error_reply_class(tag), Some(class), "tag {tag}");
        assert_eq!(
            public_error_code(tag),
            Some(v[2].parse().unwrap()),
            "tag {tag}"
        );
        // The Display text of 0x46ef710, independently recovered by action-wire.
        assert_eq!(known_wire_error_text(tag), Some(v[3]), "tag {tag}");
        let rendered = error_reply(tag, 1, || Some(v[3].to_owned())).unwrap();
        match class {
            ErrorReplyClass::Masked => {
                assert_eq!(rendered.text, format!("Unexpected error (code={})", v[2]));
                assert!(rendered.forces_static_config);
            }
            _ => {
                assert_eq!(rendered.text, v[3]);
                assert_eq!(
                    rendered.forces_static_config,
                    class == ErrorReplyClass::DisplayFlagged
                );
            }
        }
    }
    assert_eq!(counts, [183, 168, 67]);
    let mut codes: Vec<_> = (0..418).map(|t| public_error_code(t).unwrap()).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!((codes.len(), codes[417]), (418, 548));
    // No table entry past 417: the native jump would read past the table.
    assert_eq!(error_reply_class(418), None);
    assert_eq!(public_error_code(0x1a2), None);
    assert_eq!(error_reply(0xffff, 0, || unreachable!()), None);
}

#[test]
fn only_the_low_flag_byte_matters_and_only_for_flagged_tags() {
    for flag in [0, 1, 0x80, 0xff] {
        // 0x158 is flagged, 0xa6 plain and 0x81 masked.
        assert_eq!(
            reply(0x158, flag),
            ("Invalid input length".into(), flag != 0)
        );
        assert_eq!(
            reply(0xa6, flag),
            ("Referral code not registered".into(), false)
        );
        let masked = error_reply(0x81, flag, || panic!("masked arm never calls Display"));
        assert_eq!(
            masked,
            Some(ErrorReply {
                text: "Unexpected error (code=356)".into(),
                forces_static_config: true,
            })
        );
    }
    // A masked template tag needs no arguments. A displayed one does.
    assert_eq!(reply(0x21, 0), ("Unexpected error (code=32)".into(), true));
    assert!(reply(0x21, 0).0.starts_with(MASKED_PREFIX));
    assert_eq!(static_error_reply(0, 0), None);
    assert_eq!(
        error_reply(0, 0, || Some("Duplicate vault address x".into()))
            .unwrap()
            .text,
        "Duplicate vault address x"
    );
    // A renderer without the payload yields no reply for the Display arms.
    assert_eq!(error_reply(0xa6, 0, || None), None);
}

#[test]
fn modelled_handler_results_use_their_success_arms() {
    let shapes: BTreeMap<u8, &str> = SUCCESS_ARMS
        .lines()
        .skip(1)
        .map(|l| {
            let v: Vec<_> = l.split('\t').collect();
            (v[0].parse().unwrap(), v[2])
        })
        .collect();
    assert_eq!(shapes.len(), 15);
    let cases = [
        (HandlerResult::<()>::Success, "tag_only"),
        (HandlerResult::VaultCreated([4; 20]), "copy_20_at_1"),
        (HandlerResult::SubAccountCreated([5; 20]), "copy_20_at_1"),
        (
            HandlerResult::TwapCancelRejected(0xa6),
            "nested_result_unit",
        ),
        (HandlerResult::DigestVote { selected: true }, "copy_1_at_1"),
        (HandlerResult::ProposalCreated([6; 32]), "copy_32_at_1"),
        (HandlerResult::OrderRejected(0xa6), "vec_0x70_via_0x3d72170"),
    ];
    for (result, shape) in cases {
        let converted = SuccessReply::from_result(&result, 1).unwrap();
        assert_eq!(shapes[&converted.tag()], shape, "{result:?}");
    }
    assert_eq!(SuccessReply::Default.tag(), DEFAULT_REPLY_TAG);
    assert_eq!(
        SuccessReply::from_result(&HandlerResult::<()>::TwapCancelRejected(0x158), 1),
        Some(SuccessReply::TwapCancel(Some(ErrorReply {
            text: "Invalid input length".into(),
            forces_static_config: true,
        })))
    );
    // One failed item, converted with the converter's flag byte.
    assert_eq!(
        SuccessReply::from_result(&HandlerResult::<()>::OrderRejected(0x158), 1),
        Some(SuccessReply::Order(vec![OrderStatusReply::Error(
            ErrorReply {
                text: "Invalid input length".into(),
                forces_static_config: true,
            }
        )]))
    );
    assert_eq!(
        SuccessReply::from_result(&HandlerResult::Forwarded(()), 0),
        None
    );
}

fn put(data: &mut [u8], offset: usize, n: u64) {
    data[offset..offset + 8].copy_from_slice(&n.to_le_bytes());
}

fn text_action(arm: usize, len: usize) -> [u8; 160] {
    let mut data = [0; 160];
    put(&mut data, 0, 0x86 + arm as u64);
    put(&mut data, 24, len as u64);
    data
}

fn trading_state() -> TradingState {
    let mut state = TradingState::default();
    state.spot.pairs = vec![[0, 1], [2, 0]];
    state.spot.frozen = vec![None; 3];
    state.spot.classified.insert(2);
    state.dexes.push(DexState {
        market_count: 10_000,
        ..Default::default()
    });
    state.users.insert(ALIAS, None);
    state
}

/// Route one detached text action through prior-key checks, shared
/// admission and the logical referral writers.
fn route(
    gate: &mut Admission<'_>,
    user: Address,
    arm: usize,
    text: &[u8],
) -> Result<HandlerResult<()>, DispatchError> {
    let data = text_action(arm, text.len());
    let action = ActionView {
        strings: &[(8, text)],
        ..ActionView::inline(&data)
    };
    let context = HandlerContext {
        now: Moment::new(719_164, 0, 3),
        ..Default::default()
    };
    gate.handle(
        action,
        user,
        &context,
        |va, _| panic!("unexpected resolver {va:#x}"),
        |_| panic!("unexpected forwarding"),
    )
}

#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Success(SuccessReply),
    Error(ErrorReply),
}

fn convert(result: Result<HandlerResult<()>, DispatchError>, flag: u8) -> Reply {
    match result {
        Ok(r) => Reply::Success(SuccessReply::from_result(&r, flag).unwrap()),
        Err(Rejected(tag)) => Reply::Error(static_error_reply(tag, flag).unwrap()),
        Err(other) => panic!("no native reply for {other:?}"),
    }
}

fn error(text: &str, forced: bool) -> Reply {
    Reply::Error(ErrorReply {
        text: text.into(),
        forces_static_config: forced,
    })
}

fn json(reply: &Reply) -> String {
    match reply {
        Reply::Success(success) => response_json(Ok(success)),
        Reply::Error(error) => response_json(Err(error)),
    }
    .unwrap()
}

#[test]
fn set_referrer_outcomes_reach_the_stream_receipts() {
    let empty = BTreeSet::new();
    let restricted = BTreeSet::from([ALIAS]);
    let mut state = trading_state();
    let overrides = BTreeMap::from([(USER, ALIAS)]);
    let mut gate = Admission {
        overrides: Overrides::Tree(&overrides),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0, 0],
        },
        restricted: &empty,
        selector: &Default::default(),
        state: &mut state,
        accounts: &mut Default::default(),
    };
    // USER registers "Key" after enough volume.
    gate.accounts
        .referrals
        .volume_rows
        .insert(USER, BTreeMap::from([(0, 1_000_000)]));
    assert_eq!(
        route(&mut gate, USER, REGISTER_REFERRER, b"Key"),
        Ok(HandlerResult::Success)
    );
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
    let long = [b'k'; 101];
    // (user, text, period, flag byte at row +0x124, expected reply)
    let steps: [(Address, &[u8], u64, u8, Reply); 8] = [
        (USER, b"Key", 0, 1, error("Cannot self-refer", false)),
        (
            OTHER,
            b"key",
            0,
            1,
            error("Referral code not registered", false),
        ),
        (
            OTHER,
            b"Key",
            0,
            1,
            error(
                "Referral code has no more referrals left until next referral refresh.",
                false,
            ),
        ),
        (OTHER, &long, 0, 0, error("Invalid input length", false)),
        (OTHER, &long, 0, 7, error("Invalid input length", true)),
        (
            OTHER,
            b"Key",
            86_400_000,
            1,
            Reply::Success(SuccessReply::Default),
        ),
        (
            OTHER,
            b"Key",
            86_400_000,
            1,
            error("Referrer already set", false),
        ),
        (
            OTHER,
            &long,
            86_400_000,
            1,
            error("Invalid input length", true),
        ),
    ];
    let mut wire = vec![];
    for (user, text, period, flag, expected) in steps {
        gate.accounts.referral_period_ms = period;
        let data = text_action(SET_REFERRER, text.len());
        let strings = [(8, text)];
        let row = StreamAction {
            expires_after: None,
            action: ActionView {
                strings: &strings,
                ..ActionView::inline(&data)
            },
            metadata: [9; 16],
            user,
            conversion: flag,
            context: None,
        };
        let mut out = vec![];
        caller.append(
            [row],
            &mut out,
            |_, user, _| route(&mut gate, user, SET_REFERRER, text),
            convert,
        );
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].user, &out[0].reply), (user, &expected));
        wire.push(json(&out[0].reply));
    }
    let err = |text: &str| format!(r#"{{"status":"err","response":"{text}"}}"#);
    assert_eq!(
        wire,
        [
            err("Cannot self-refer"),
            err("Referral code not registered"),
            err("Referral code has no more referrals left until next referral refresh."),
            err("Invalid input length"),
            err("Invalid input length"),
            r#"{"status":"ok","response":{"type":"default"}}"#.to_owned(),
            err("Referrer already set"),
            err("Invalid input length"),
        ]
    );
    assert_eq!((caller.sequence, caller.dispatch_count), (Some(8), 8));
    assert_eq!(gate.accounts.referred[&OTHER].referrer, Some(USER));
    // A restricted alias on the original key fails before the length check.
    gate.restricted = &restricted;
    assert_eq!(
        convert(route(&mut gate, USER, SET_REFERRER, &long), 1),
        error("Can only send reduce-only orders.", true)
    );
    // An expired row never reaches the router and keeps the plain arm.
    let data = text_action(SET_REFERRER, 3);
    let strings: [(usize, &[u8]); 1] = [(8, b"Key")];
    let expired = StreamAction {
        expires_after: Some(0),
        action: ActionView {
            strings: &strings,
            ..ActionView::inline(&data)
        },
        metadata: [9; 16],
        user: OTHER,
        conversion: 1,
        context: None,
    };
    let mut out = vec![];
    caller.append(
        [expired],
        &mut out,
        |_, _, _| unreachable!("expired rows skip the router"),
        convert,
    );
    assert_eq!(out[0].reply, error("Action already expired", false));
    assert_eq!(
        json(&out[0].reply),
        r#"{"status":"err","response":"Action already expired"}"#
    );
    assert_eq!((caller.sequence, caller.dispatch_count), (Some(9), 8));
}

#[test]
fn reply_names_follow_the_json_records() {
    let (mut envelope, mut success, mut order, mut cancel) = (vec![], vec![], vec![], vec![]);
    for line in WIRE.lines().skip(1) {
        let v: Vec<_> = line.split('\t').collect();
        match v[0] {
            "envelope" => envelope.push((v[1], v[2])),
            "success" => {
                assert_eq!(v[1].parse::<usize>().unwrap(), success.len());
                success.push(v[2]);
            }
            "order_status" => {
                assert_eq!(v[1].parse::<usize>().unwrap(), order.len());
                order.push(v[2]);
            }
            "cancel_status" => cancel.push((v[1], v[2])),
            other => panic!("unexpected row kind {other}"),
        }
    }
    assert_eq!(envelope, [("0", "ok"), ("1", "err")]);
    assert_eq!(success, SUCCESS_TYPE_NAMES);
    assert_eq!(order, ORDER_STATUS_NAMES);
    assert_eq!(cancel, [("none", "success"), ("some", "error")]);
    let items = [
        OrderStatusReply::WaitingForFill,
        OrderStatusReply::WaitingForTrigger,
        OrderStatusReply::Error(static_error_reply(0x158, 0).unwrap()),
    ];
    for item in &items {
        let name = ORDER_STATUS_NAMES[item.tag() as usize];
        assert!(json(&Reply::Success(SuccessReply::Order(vec![item.clone()]))).contains(name));
    }
    let replies = [
        SuccessReply::Order(vec![]),
        SuccessReply::Cancel(vec![]),
        SuccessReply::Default,
    ];
    for success in &replies {
        let text = json(&Reply::Success(success.clone()));
        let label = format!(
            r#"{{"status":"ok","response":{{"type":"{}""#,
            success.type_name()
        );
        assert!(text.starts_with(&label), "{text}");
    }
}

#[test]
fn json_replies_match_the_emulated_writer() {
    let vectors: BTreeMap<&str, &str> = VECTORS
        .lines()
        .skip(1)
        .map(|line| line.split_once('\t').unwrap())
        .collect();
    let plain = static_error_reply(0xa3, 0).unwrap();
    let length = static_error_reply(0x158, 0).unwrap();
    let escapes = ErrorReply {
        text: "quote \" back \\ nl \n tab \t bell \u{7} del \u{7f} utf8 \u{e9}".into(),
        forces_static_config: false,
    };
    let rejected = HandlerResult::<()>::OrderRejected(0x158);
    let cases: [(&str, Result<SuccessReply, ErrorReply>); 9] = [
        ("error", Err(plain.clone())),
        ("error_masked", Err(static_error_reply(0x81, 0).unwrap())),
        ("error_escapes", Err(escapes)),
        ("default", Ok(SuccessReply::Default)),
        (
            "order",
            Ok(SuccessReply::Order(vec![
                OrderStatusReply::Error(length),
                OrderStatusReply::WaitingForFill,
                OrderStatusReply::WaitingForTrigger,
            ])),
        ),
        (
            "order_one_error",
            Ok(SuccessReply::from_result(&rejected, 0).unwrap()),
        ),
        ("order_empty", Ok(SuccessReply::Order(vec![]))),
        ("cancel", Ok(SuccessReply::Cancel(vec![None, Some(plain)]))),
        ("cancel_empty", Ok(SuccessReply::Cancel(vec![]))),
    ];
    assert_eq!(vectors.len(), cases.len());
    for (name, reply) in cases {
        let json = response_json(reply.as_ref());
        assert_eq!(json.as_deref(), Some(vectors[name]), "{name}");
    }
    // The data writers of tags 2, 5, 7, 10 and 11 are not modelled.
    for success in [
        SuccessReply::VaultCreated([4; 20]),
        SuccessReply::SubAccountCreated([5; 20]),
        SuccessReply::TwapCancel(None),
        SuccessReply::DigestVote { selected: true },
        SuccessReply::ProposalCreated([6; 32]),
    ] {
        assert_eq!(response_json(Ok(&success)), None);
    }
}
