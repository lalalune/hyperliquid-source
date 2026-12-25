// SPDX-License-Identifier: MIT
//! RE-010 #3924. Wrapper results and state deltas from #115, including the
//! length precedence and zero quota absent from the direct writer fixtures.
use super::*;
use crate::engine::parse_hex_20;
use referral_code::{Referrer, State as Referrals};

const INPUTS: &str =
    include_str!("../../../../../research/work-items/RE-004-i3913-register-referrer-emulation/vectors.tsv");
const RESULTS: &str =
    include_str!("../../../../../research/work-items/RE-010-i3924-register-referrer-block/results.tsv");

fn register(code: &str) -> Step {
    Step::RegisterReferrer(code.to_owned())
}

fn code(hex: &str) -> String {
    let bytes = hex.strip_prefix('x').unwrap();
    let bytes = (0..bytes.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&bytes[i..i + 2], 16).unwrap())
        .collect();
    String::from_utf8(bytes).unwrap()
}

fn add_rows(state: &mut Referrals, refs: &str, codes: &str) {
    for row in refs.split(';').filter(|row| *row != "-") {
        let fields = row.split('/').collect::<Vec<_>>();
        let record = Referrer {
            code: code(fields[1]),
            history: Default::default(),
            remaining: fields[2].parse().unwrap(),
            bucket: fields[3].parse().unwrap(),
            configured_quota: fields[4].parse().unwrap(),
        };
        assert!(
            state
                .referrers
                .insert(parse_hex_20(fields[0]).unwrap(), record)
                .is_none()
        );
    }
    for row in codes.split(';').filter(|row| *row != "-") {
        let (name, owner) = row.split_once('/').unwrap();
        assert!(state.codes.insert(code(name), parse_hex_20(owner).unwrap()).is_none());
    }
}

#[test]
fn block_results_and_both_indexes_follow_the_three_wrappers() {
    let inputs = INPUTS
        .lines()
        .filter(|line| line.starts_with("case\t"))
        .enumerate()
        .map(|(i, row)| (i, row.split('\t').collect::<Vec<_>>()))
        .filter(|(_, row)| row[2] == "0");
    let mut results = RESULTS.lines().skip(1);
    let mut count = 0;
    for (i, input) in inputs {
        let target: Vec<_> = results.next().unwrap().split('\t').collect();
        assert_eq!(target[0].parse::<usize>().unwrap(), i);
        let user = parse_hex_20(input[3]).unwrap();
        let mut ledgers = with_owner();
        ledgers.spot.user_states.entry(user).or_default();
        let state = &mut ledgers.referrals;
        add_rows(state, input[7], input[8]);
        if input[6] != "-" {
            let volumes = input[6]
                .split(',')
                .filter(|s| !s.is_empty())
                .enumerate()
                .map(|(key, v)| (key as u64, v.parse().unwrap()))
                .collect();
            state.volume_rows.insert(user, volumes);
        }
        let mut expected = state.clone();
        add_rows(&mut expected, target[4], target[5]);
        let outcome = match (target[1], target[2]) {
            ("14", "0") => APPLIED,
            ("15", tag) => ActionResult::Rejected(u16::from_str_radix(tag, 16).unwrap()),
            _ => panic!("unexpected wrapper result"),
        };
        let result = at(&mut ledgers, START, vec![(user, START, register(&code(input[4])))]);
        assert_eq!(result, [outcome], "{}", input[1]);
        assert_eq!(ledgers.replay.usage[&user].weight, 1);
        assert_eq!(ledgers.referrals, expected, "{}", input[1]);
        let restored = Ledgers::decode(ChainName::Testnet, &ledgers.encode()).unwrap();
        assert_eq!(restored.referrals, expected, "restoring {}", input[1]);
        count += 1;
    }
    assert_eq!(count, 142);
    assert!(results.next().is_none());
}

fn payload(action: &[u8], vault_address: Option<Address>) -> Vec<u8> {
    let mut signature = [1; 65];
    signature[64] = 27;
    let record = SignedAction {
        signature,
        vault_address,
        action,
        is_frontend: false,
        nonce: START,
        expires_after: None,
    };
    encode_payload(START, &[record]).unwrap()
}

#[test]
fn wire_admission_and_replay_precede_registration() {
    let mut ledgers = with_owner();
    let body = L1Action::RegisterReferrer { code: "a\0é" }
        .encode(ContainerMode::Map)
        .unwrap();
    let decode = |ledgers: &Ledgers, named| {
        plan(&payload(&body, named), ChainName::Testnet, ledgers)
            .unwrap()
            .unwrap()
    };
    let first = decode(&ledgers, None);
    let user = first.actions[0].signer.unwrap();
    assert!(first.actions[0].known_user);
    assert_eq!(first.run(&mut ledgers, 1).unwrap(), [UNKNOWN]);
    assert!(!ledgers.replay.rings.contains_key(&user));
    ledgers.spot.user_states.entry(user).or_default();
    let named = decode(&ledgers, Some(OWNER));
    let other = named.actions[0].signer.unwrap();
    ledgers.spot.user_states.entry(other).or_default();
    assert_eq!(named.run(&mut ledgers, 1).unwrap(), [ActionResult::Rejected(0x15)]);
    assert!(!ledgers.replay.rings.contains_key(&other));
    ledgers.referrals.volume_rows.insert(user, [(3, 1_000_000)].into());
    assert_eq!(decode(&ledgers, None).run(&mut ledgers, 1).unwrap(), [APPLIED]);
    assert_eq!(ledgers.referrals.codes["a\0é"], user);
    assert_eq!(
        decode(&ledgers, None).run(&mut ledgers, 1).unwrap(),
        [ActionResult::Rejected(0xcd)]
    );
    let mut malformed = payload(&body, None);
    let key = malformed.windows(5).position(|w| w == b"\xa4code").unwrap();
    malformed[key + 4] = b'x';
    assert_eq!(
        plan(&malformed, ChainName::Testnet, &ledgers).unwrap_err(),
        "action 0: malformed"
    );
    malformed.truncate(malformed.len() - 1);
    assert!(plan(&malformed, ChainName::Testnet, &ledgers).is_err());
}

#[test]
fn an_agent_registers_its_owner_and_a_refusal_consumes_its_nonce() {
    let mut ledgers = with_owner();
    at(&mut ledgers, START, vec![(OWNER, START, approve(AGENT, None))]);
    let rows = vec![(AGENT, START, register("a")), (AGENT, START, register("b"))];
    assert_eq!(
        at(&mut ledgers, START, rows),
        [ActionResult::Rejected(0xa9), ActionResult::Rejected(0xcd)]
    );
    ledgers.referrals.volume_rows.insert(OWNER, [(0, 1_000_000)].into());
    assert_eq!(stored(&mut ledgers, AGENT, START, [register("a")]), [APPLIED]);
    assert_eq!(ledgers.referrals.codes["a"], OWNER);
    let row = ledgers.referrals.referrers.get_mut(&OWNER).unwrap();
    row.history.insert(USER, [0, 17, u32::MAX]);
    ledgers.referrals.codes.insert("alias".into(), USER);
    let before = ledgers.referrals.clone();
    assert_eq!(
        stored(&mut ledgers, OWNER, START, [register("alias")]),
        [ActionResult::Rejected(0xa8)]
    );
    assert_eq!(ledgers.referrals, before);
    let mut encoded = ledgers.encode();
    encoded.pop();
    assert!(Ledgers::decode(ChainName::Testnet, &encoded).is_err());
}

#[test]
fn same_block_fill_credits_only_the_charged_side() {
    let mut ledgers = traded();
    assert_eq!(ledgers.referrals.volume_rows[&USER].values().sum::<u64>(), 100_000_000);
    assert_eq!(
        ledgers.referrals.volume_rows[&OWNER],
        ledgers.referrals.volume_rows[&USER]
    );
    assert!(!ledgers.referrals.volume_rows.contains_key(&AGENT));
    let privileged = node115_fees::PRIVILEGED_OPEN_ORDER_ADDRESSES[0];
    ledgers.perps.balances.insert(privileged, 1_000_000_000_000);
    // A protected vault cannot submit a new order to this runner. Seed an
    // existing bid inside the spread and let the regular user hit it.
    let bid = InsertOrderRequest {
        oid: 50,
        user: privileged,
        side: Side::Bid,
        limit_px: Px(9_999),
        sz: Sz(2_000_000),
        tif: Tif::Gtc,
        reduce_only: false,
        timestamp: START,
        cloid: None,
        builder: None,
    };
    ledgers
        .books
        .insert_order(0, bid, &mut UnboundedRiskOracle::default(), &mut NoopOverflowSink)
        .unwrap();
    let rows = vec![
        (AGENT, START + 1, register("taker")),
        (AGENT, START + 2, order(false, 9_999, 2_000_000)),
        (AGENT, START + 3, register("taker")),
        (privileged, START + 1, register("maker")),
    ];
    let results = at(&mut ledgers, START, rows);
    assert_eq!(results[0], ActionResult::Rejected(0xa9));
    assert_eq!(results[2..], [APPLIED, ActionResult::Rejected(0xa9)], "{results:?}");
    assert_eq!(ledgers.referrals.volume_rows[&AGENT].values().sum::<u64>(), 1_999_800);
    assert_eq!(ledgers.perps.trading.as_ref().unwrap().volume(&privileged), 1_999_800);
    assert!(!ledgers.referrals.volume_rows.contains_key(&privileged));
}

#[test]
fn legacy_checkpoints_have_no_implicit_credit_and_duplicate_rows_are_refused() {
    // The sections before the mark of `cumLedger`, which would follow them.
    let mut ledgers = Ledgers { coverage: Default::default(), ..traded() };
    // Keep the final pre-registration section, even with no referral rows.
    ledgers.bridge.dvpd = 1.0;
    ledgers.referrals = Referrals::default();
    let prefix = ledgers.encode();
    let decode = |bytes: &[u8]| Ledgers::decode(ChainName::Testnet, bytes);
    let mut restored = decode(&prefix).unwrap();
    assert_eq!(restored.perps.trading.as_ref().unwrap().volume(&OWNER), 100_000_000);
    assert!(restored.referrals.volume_rows.is_empty());
    let rows = vec![(OWNER, START + 2, register("legacy"))];
    assert_eq!(at(&mut restored, START, rows), [ActionResult::Rejected(0xa9)]);
    ledgers.referrals.volume_rows.insert(OWNER, [(0, 1_000_000)].into());
    assert!(ledgers.encode().starts_with(&prefix));
    let mut corrupt = prefix;
    crate::ledgers::put(&mut corrupt, vec![(OWNER, vec![(0_u64, 1_u64), (0, 1_000_000)])]);
    corrupt.extend([0, 0]); // Empty referrer and code indexes.
    assert_eq!(decode(&corrupt).err().unwrap(), "ledger encoding is not canonical");
}
