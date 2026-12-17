//! The native inputs are in RE-005-node115-order-signing/orders.py.
use action_wire::{
    eip712::ChainSelector,
    user::{orders::*, ContainerMode, DataMode, MultiSigPayload, NamedAction, SignedAction},
    ActionContext,
};

const CASES: &str =
    include_str!("../../../research/work-items/RE-005-node115-order-signing/orders.tsv");
const SIZES: [u64; 12] = [
    0,
    1,
    10,
    100,
    123000,
    10000000,
    100000000,
    100000002,
    21890123456,
    4294967295,
    4294967296,
    i64::MAX as u64,
];
const LENGTHS: [usize; 12] = [0, 1, 2, 1, 2, 1, 3, 1, 1, 2, 15, 16];
const CONTEXT: ActionContext = ActionContext {
    chain: ChainSelector::Mainnet,
    nonce: 0x0123456789abcdef,
    vault_address: None,
    expires_after: None,
};

fn bytes(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn check_order(order: &Order, n: usize) {
    assert_eq!(order.price.atoms(), SIZES[n % 12]);
    assert_eq!(order.size.atoms(), SIZES[(n + 1) % 12]);
    assert_eq!(order.reduce_only, n & 4 != 0);
    assert_eq!(order.is_buy, n & 2 != 0);
    assert_eq!(
        order.cloid,
        (n & 1 == 1).then(|| std::array::from_fn(|i| (i + n) as u8))
    );
    let expected = match n % 9 {
        0..=3 => OrderType::Trigger {
            is_market: n & 2 != 0,
            trigger_px: Quantity::from_atoms(SIZES[(n + 5) % 12]).unwrap(),
            tpsl: if n & 1 == 0 {
                TriggerKind::TakeProfit
            } else {
                TriggerKind::StopLoss
            },
        },
        j => OrderType::Limit(
            [
                TimeInForce::Alo,
                TimeInForce::Ioc,
                TimeInForce::Gtc,
                TimeInForce::FrontendMarket,
                TimeInForce::LiquidationMarket,
            ][j - 4],
        ),
    };
    assert_eq!(order.order_type, expected);
}

fn check_native(action: &OrderAction<'_>, case: usize) {
    match action {
        OrderAction::Order {
            orders,
            grouping,
            builder,
        } => {
            assert_eq!(orders.len(), LENGTHS[case]);
            for (i, item) in orders.iter().enumerate() {
                check_order(item, i + case);
            }
            match case % 4 {
                0 => assert_eq!(*grouping, Grouping::Na),
                1 => assert_eq!(*grouping, Grouping::NormalTpsl),
                2 => assert_eq!(*grouping, Grouping::PositionTpsl),
                _ => assert!(matches!(grouping, Grouping::P(_))),
            }
            assert_eq!(builder.is_some(), !case.is_multiple_of(3));
            if let Some(info) = builder {
                assert_eq!(info.builder, std::array::from_fn(|n| (case + n) as u8));
                assert_eq!(info.shares.len(), if case % 3 == 1 { 0 } else { 2 });
                if case == 2 {
                    assert_eq!(
                        info.shares[0],
                        BuilderShare {
                            builder: [1; 20],
                            share: 127
                        }
                    );
                    assert_eq!(
                        info.shares[1],
                        BuilderShare {
                            builder: [2; 20],
                            share: 128
                        }
                    );
                }
            }
        }
        OrderAction::BatchModify { modifies, a } => {
            assert_eq!(modifies.len(), LENGTHS[case]);
            assert_eq!(*a, case & 1 != 0);
            for (i, item) in modifies.iter().enumerate() {
                check_order(&item.order, i + case);
                assert_eq!(matches!(item.oid, OrderId::Client(_)), (case + i) & 1 != 0);
            }
        }
        OrderAction::Modify { modification, a } => {
            assert_eq!(*a, case & 2 != 0);
            check_order(&modification.order, case);
            if case & 1 != 0 {
                assert_eq!(
                    modification.oid,
                    OrderId::Client(std::array::from_fn(|n| (case + 1 + n) as u8))
                );
            }
        }
        OrderAction::Cancel { cancels, f } => {
            assert_eq!(cancels.len(), LENGTHS[case]);
            assert_eq!(*f, case & 1 != 0);
            if case == 11 {
                assert_eq!(cancels[0].oid, u64::MAX);
            }
        }
        OrderAction::CancelByCloid { cancels, f } => {
            assert_eq!(cancels.len(), LENGTHS[case]);
            assert_eq!(*f, case & 1 != 0);
            for (i, item) in cancels.iter().enumerate() {
                assert_eq!(item.cloid, std::array::from_fn(|j| (j + i + case) as u8));
            }
        }
        OrderAction::TwapOrder { twap, details } => {
            assert_eq!(twap.size.atoms(), SIZES[case]);
            assert_eq!(twap.is_buy, case & 1 != 0);
            assert_eq!(twap.reduce_only, case & 2 != 0);
            assert_eq!(twap.randomize, case & 4 != 0);
            assert_eq!(details.is_none(), case % 5 == 4);
            if let Some(value) = details {
                assert_eq!(value.t.is_some(), case % 5 >= 2);
                assert_eq!(value.s.is_some(), matches!(case % 5, 1 | 3));
            }
        }
        OrderAction::TrailingStop {
            size,
            retracement,
            activation_px,
            ..
        } => {
            assert_eq!(*size, format!("sz{case}"));
            assert_eq!(matches!(retracement, Retracement::Pct(_)), case & 1 == 0);
            assert_eq!(activation_px.is_none(), case % 3 == 1);
        }
    }
}

#[test]
fn order_variants_match_serializers_and_both_recovery_callers() {
    let payload = MultiSigPayload {
        payload_multi_sig_user: std::array::from_fn(|n| n as u8 + 21),
        outer_signer: std::array::from_fn(|n| n as u8 + 41),
    };
    let mut seen = std::collections::BTreeSet::new();
    for line in CASES.lines().skip(1) {
        let r: Vec<_> = line.split('\t').collect();
        let index: usize = r[0].parse().unwrap();
        let case: usize = r[1].parse().unwrap();
        assert!(seen.insert((index, case)));
        let compact = bytes(r[2]);
        let named = bytes(r[3]);
        let action =
            OrderAction::decode(&compact).unwrap_or_else(|| panic!("compact {index} case {case}"));
        assert_eq!(action.variant().index, index);
        assert_eq!(OrderAction::decode(&named).as_ref(), Some(&action));
        check_native(&action, case);
        let map = NamedAction::parse(&named).unwrap();
        for (i, extra) in [None, Some(payload)].into_iter().enumerate() {
            let expected = bytes(r[4 + i]);
            assert_eq!(
                map.signing_digest(&CONTEXT, extra).unwrap().as_slice(),
                expected
            );
            assert_eq!(
                action.signing_digest(&CONTEXT, extra).unwrap().as_slice(),
                expected
            );
        }
        for (mode, raw) in [
            (ContainerMode::Map, &named),
            (ContainerMode::Array, &compact),
        ] {
            assert_eq!(&action.encode(mode).unwrap(), raw);
            let signed = SignedAction {
                signature: [0; 65],
                vault_address: None,
                action: raw,
                is_frontend: false,
                nonce: CONTEXT.nonce,
                expires_after: None,
            };
            assert_eq!(
                signed.signing_body(DataMode::Binary, &mut []).unwrap(),
                named
            );
            let mut bad = raw.clone();
            bad[0] -= 1;
            assert!(OrderAction::decode(&bad).is_none());
            bad[0] += 1;
            bad.push(0xc0);
            assert!(OrderAction::decode(&bad).is_none());
            for cut in 0..raw.len() {
                assert!(OrderAction::decode(&raw[..cut]).is_none());
            }
        }
    }
    assert_eq!(seen.len(), 84);
}

#[test]
fn orders_require_exact_decimal_fields_enums_and_collection_sizes() {
    assert!(Quantity::from_atoms(1 << 63).is_none());
    assert!(Quantity::from_atoms(u64::MAX).is_none());
    for raw in [
        b"\x92\xa6cancel\xdd\xff\xff\xff\xff".as_slice(),
        b"\x92\xa6cancel\xdc\x00\x00",
        b"\x93\xa6cancel\x90\xc2",
        b"\x93\xa5order\x90\xa2Na",
        b"\x93\xa5order\x90\x91\x00",
    ] {
        assert!(OrderAction::decode(raw).is_none());
    }
    for (index, case, old, new) in [
        (12, 0, "0", "00"),
        (12, 0, "0", "-1"),
        (12, 0, "0", "0.1e8"),
        (12, 0, "0", "0.123456789"),
        (12, 0, "0", "0.10"),
        (12, 0, "0", "0."),
        (12, 0, "0", "92233720368.54775808"),
        (12, 0, "0", "99999999999.99999999"),
        (12, 0, "tp", "TP"),
        (12, 0, "trigger", "trIgger"),
        (12, 4, "Alo", "alo"),
        (89, 1, "px", "PX"),
        (14, 3, "p", "x"),
    ] {
        let line = CASES
            .lines()
            .find(|v| v.starts_with(&format!("{index}\t{case}\t")))
            .unwrap();
        let mut wire = bytes(line.split('\t').nth(3).unwrap());
        let tagged = |s: &str| [&[0xa0 + s.len() as u8][..], s.as_bytes()].concat();
        let part = tagged(old);
        let pos = wire.windows(part.len()).rposition(|v| v == part).unwrap();
        wire.splice(pos..pos + part.len(), tagged(new));
        assert!(OrderAction::decode(&wire).is_none(), "{index} {case} {new}");
        assert!(NamedAction::parse(&wire).is_none());
    }
}

#[test]
fn nested_limit_px_in_modify_batch_and_placement() {
    for (index, case, count) in [(12, 4, 1), (2, 2, 2), (14, 2, 2)] {
        let row = CASES
            .lines()
            .find(|line| line.starts_with(&format!("{index}\t{case}\t")))
            .unwrap();
        let named = bytes(row.split('\t').nth(3).unwrap());
        let expected = OrderAction::decode(&named).unwrap();
        let mut wire = named.clone();
        let offsets: Vec<_> = named
            .windows(2)
            .enumerate()
            .filter_map(|(i, key)| (key == b"\xa1p").then_some(i))
            .collect();
        assert_eq!(offsets.len(), count);
        for i in offsets.into_iter().rev() {
            wire.splice(i..i + 2, *b"\xa7limitPx");
            assert_eq!(
                OrderAction::decode(&wire).as_ref(),
                Some(&expected),
                "index {index}"
            );
            assert!(NamedAction::parse(&wire).is_none());
        }
    }
}

#[test]
fn limit_px_is_only_the_price_key() {
    // The placement grouping has its own unrelated "p" tag.
    let row = CASES
        .lines()
        .find(|line| line.starts_with("14\t3\t"))
        .unwrap();
    let mut placement = bytes(row.split('\t').nth(3).unwrap());
    let tag = placement.windows(2).rposition(|w| w == b"\xa1p").unwrap();
    placement.splice(tag..tag + 2, *b"\xa7limitPx");
    assert!(OrderAction::decode(&placement).is_none());

    let row = CASES
        .lines()
        .find(|line| line.starts_with("12\t4\t"))
        .unwrap();
    let named = bytes(row.split('\t').nth(3).unwrap());
    let change = |old: &[u8], new: &[u8]| {
        let mut wire = named.clone();
        let i = wire.windows(old.len()).position(|w| w == old).unwrap();
        wire.splice(i..i + old.len(), new.iter().copied());
        assert!(OrderAction::decode(&wire).is_none());
    };
    change(b"\xa1p", b"\xa2sz");
    change(b"\xa1s", b"\xa7limitPx");
    change(b"\xa1p", b"\xa7limitPX");
    change(b"\xa1p", b"\xa6limitPx");
    change(b"\xa1p", b"\xa7limitPx\xa1p");
    change(b"\xa1p\xa70.00123", b"\xa7limitPx\xa80.001230");
    change(b"\xa1p\xa70.00123\xa1s", b"\xa7limitPx\xa70.00123\xa1p");
}

fn order_map(index: usize, case: usize) -> Vec<u8> {
    let prefix = format!("{index}\t{case}\t");
    let row = CASES
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap();
    bytes(row.split('\t').nth(3).unwrap())
}

fn replace_first(wire: &mut Vec<u8>, old: &[u8], new: &[u8]) {
    let i = wire.windows(old.len()).position(|w| w == old).unwrap();
    wire.splice(i..i + old.len(), new.iter().copied());
}

fn check_order_aliases(aliases: &[(&[u8], &[u8])]) {
    for (index, case, count) in [
        (12, 4, 1),
        (12, 6, 1),
        (12, 10, 1),
        (12, 11, 1),
        (2, 2, 2),
        (14, 2, 2),
    ] {
        let named = order_map(index, case);
        let expected = OrderAction::decode(&named).unwrap();
        let mut wire = named.clone();
        for _ in 0..count {
            for &(short, long) in aliases {
                replace_first(&mut wire, short, long);
            }
            let signed = SignedAction {
                signature: [0; 65],
                vault_address: None,
                action: &wire,
                is_frontend: false,
                nonce: CONTEXT.nonce,
                expires_after: None,
            };
            assert!(NamedAction::parse(&wire).is_none());
            assert!(signed.signing_body(DataMode::Binary, &mut []).is_none());
            let decoded =
                OrderAction::decode(&wire).unwrap_or_else(|| panic!("index {index} case {case}"));
            assert_eq!(decoded, expected);
            assert_eq!(decoded.encode(ContainerMode::Map).unwrap(), named);
        }
    }
}

#[test]
fn order_aliases_asset() {
    check_order_aliases(&[(b"\xa1a", b"\xa5asset")]);
}

#[test]
fn order_aliases_asset_stays_in_nested_order() {
    // The modify flag, cancel and TWAP records also use "a".
    for mut wire in [order_map(12, 10), order_map(3, 1), order_map(36, 4)] {
        assert!(OrderAction::decode(&wire).is_some());
        let i = wire.windows(2).rposition(|w| w == b"\xa1a").unwrap();
        wire.splice(i..i + 2, *b"\xa5asset");
        assert!(OrderAction::decode(&wire).is_none());
    }
}

#[test]
fn order_aliases_is_buy() {
    check_order_aliases(&[(b"\xa1b", b"\xa5isBuy")]);
}

#[test]
fn order_aliases_sz() {
    check_order_aliases(&[(b"\xa1s", b"\xa2sz")]);
}

#[test]
fn order_aliases_together() {
    check_order_aliases(&[
        (b"\xa1a", b"\xa5asset"),
        (b"\xa1b", b"\xa5isBuy"),
        (b"\xa1p", b"\xa7limitPx"),
        (b"\xa1s", b"\xa2sz"),
    ]);
}

#[test]
fn order_aliases_require_exact_keys_and_values() {
    let reject = |old: &[u8], new: &[u8]| {
        let mut wire = order_map(12, 4);
        replace_first(&mut wire, old, new);
        assert!(OrderAction::decode(&wire).is_none());
    };
    reject(b"\xa1a", b"\xa5asseT");
    reject(b"\xa1a", b"\xd9\x05asset");
    reject(b"\x86\xa1a", b"\x87\xa1a\x01\xa5asset");
    reject(b"\x86\xa1a", b"\x87\xa5asset\x01\xa1a");
    reject(b"\xa1a\xcd\xff\xff", b"\xa5asset\xff");
    reject(b"\xa1a\xcd\xff\xff", b"\xa5asset\xce\x00\x00\xff\xff");
    reject(
        b"\xa1a\xcd\xff\xff",
        b"\xa5asset\xcf\x00\x00\x00\x01\x00\x00\x00\x00",
    );
    reject(b"\xa1b", b"\xa5isBid");
    reject(b"\xa1b", b"\xa5isbuy");
    reject(b"\xa1b", b"\xa2sz");
    reject(b"\xa1b", b"\xd9\x05isBuy");
    reject(b"\xa1b\xc2", b"\xa5isBuy\x00");
    reject(b"\xa1b", b"\xa5isBuy\xc2\xa1b");
    reject(b"\xa1s", b"\xa2sZ");
    reject(b"\xa1s", b"\xa5isBuy");
    reject(b"\xa1s", b"\xd9\x02sz");
    reject(b"\xa1s\xa30.1", b"\xa2sz\xa40.10");
    reject(b"\xa1s", b"\xa2sz\xa30.1\xa1s");

    for (key, alias) in [(b"\xa1b", &b"\xa5isBuy"[..]), (b"\xa1s", &b"\xa2sz"[..])] {
        // Builder and TWAP use the same short keys in different records.
        for mut wire in [order_map(14, 2), order_map(36, 4)] {
            let i = wire.windows(2).rposition(|w| w == key).unwrap();
            wire.splice(i..i + 2, alias.iter().copied());
            assert!(OrderAction::decode(&wire).is_none());
        }
    }
}

#[test]
fn nested_order_tail_aliases() {
    // Modify, batchModify and order all feed the same #115 reader at 0x205bdd0.
    let aliases: [(&[u8], &[u8]); 3] = [
        (b"\xa1r", b"\xaareduceOnly"),
        (b"\xa1t", b"\xa9orderType"),
        (b"\xa1c", b"\xa5cloid"),
    ];
    for (index, case) in [(12, 1), (12, 4), (12, 5), (2, 2), (2, 6), (14, 2)] {
        let named = order_map(index, case);
        for mask in 1..8 {
            let mut wire = named.clone();
            for (bit, &(short, long)) in aliases.iter().enumerate() {
                if mask & (1 << bit) != 0 {
                    while wire.windows(2).any(|key| key == short) {
                        replace_first(&mut wire, short, long);
                    }
                }
            }
            if wire == named {
                continue; // Optional client ID absent.
            }
            let decoded = OrderAction::decode(&wire)
                .unwrap_or_else(|| panic!("index {index} case {case} mask {mask}"));
            check_native(&decoded, case);
            assert_eq!(decoded.encode(ContainerMode::Map).unwrap(), named);
            assert!(NamedAction::parse(&wire).is_none());
        }
    }
}

#[test]
fn nested_order_tail_aliases_are_exact_and_local() {
    let reject = |index, case, old: &[u8], new: &[u8]| {
        let mut wire = order_map(index, case);
        replace_first(&mut wire, old, new);
        assert!(OrderAction::decode(&wire).is_none(), "{new:?}");
    };
    reject(12, 5, b"\xa1r", b"\xaareduceonly");
    reject(12, 5, b"\xa1t", b"\xa9orderTypE");
    reject(12, 5, b"\xa1c", b"\xa5cloiD");
    reject(12, 5, b"\xa1r\xc3", b"\xaareduceOnly\x01");
    reject(12, 5, b"\xa1t\x81", b"\xa9orderType\x82");
    reject(12, 5, b"\xa1c\xd9\x22", b"\xa5cloid\xd9\x21");
    reject(12, 5, b"\xa1c", b"\xd9\x05cloid");
    reject(12, 5, b"\xa1t", b"\xaareduceOnly");
    reject(12, 5, b"\xa1r", b"\xaareduceOnly\xc3\xa1r");
    reject(12, 5, b"\xa1r", b"\xa1r\xc3\xaareduceOnly");
    // These are other records with superficially similar field names.
    reject(36, 4, b"\xa1r", b"\xaareduceOnly");
    reject(36, 4, b"\xa1t", b"\xa9orderType");
    reject(4, 1, b"\xa5cloid", b"\xa1c");
}
