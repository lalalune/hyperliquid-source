//! RE-010. Non-runtime checks for the node #115 dispatch path.
use action_dispatch::{
    action_wire::Address,
    admission::{classify_action_tag, ClassifierAction, TIMED_ROUTER_MAX_CWITHDRAW_WORD as LIMIT},
    aliases::{hash_address, AliasError, AliasRow, AliasTable, Overrides},
    checks::{
        is_special_address,
        AdmissionKey::*,
        DexState,
        Market::{Perp, Spot},
        Selection, TradingState,
    },
    selection::{
        ActionView, Admission,
        DispatchError::{self, *},
        HandlerArgs, HandlerContext, HandlerResult, SelectorState,
    },
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const USER: Address = [1; 20];
const ALIAS: Address = [2; 20];
const OTHER: Address = [3; 20];

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}
fn address(s: &str) -> Address {
    assert_eq!(s.len(), 40);
    std::array::from_fn(|i| hex(&s[2 * i..2 * i + 2]) as u8)
}
fn put(data: &mut [u8], offset: usize, n: u64) {
    data[offset..offset + 8].copy_from_slice(&n.to_le_bytes());
}
fn bytes(i: usize) -> [u8; 160] {
    let mut data = [0; 160];
    put(&mut data, 0, 0x86 + i as u64);
    data
}
fn state() -> TradingState {
    let mut state = TradingState::default();
    state.spot.pairs = vec![[0, 1], [2, 0]];
    state.spot.frozen = vec![None; 3];
    state.spot.classified.insert(2);
    state.dexes.push(DexState {
        market_count: 10_000,
        ..Default::default()
    });
    state.dexes.push(DexState {
        market_count: 2,
        name: Some(b"abcd".to_vec()),
        approvals: Some(BTreeMap::from([(ALIAS, true)])),
    });
    state.users.insert(ALIAS, None);
    state
}
fn unexpected(va: u64, _: &[u8]) -> Result<usize, DispatchError> {
    panic!("unexpected resolver {va:#x}")
}
fn empty_table() -> AliasTable<'static> {
    AliasTable {
        rows: &[],
        controls: &[],
        buckets: &[],
        seeds: [0, 0],
    }
}

#[test]
fn address_hash_matches_all_recorded_hash20_vectors() {
    let vectors = include_str!("../../../research/work-items/fees-ledger-maps-115/vectors.tsv");
    let mut count = 0;
    for row in vectors.lines().skip(1) {
        let v: Vec<_> = row.split('\t').collect();
        if v[1] != "hash20" {
            continue;
        }
        assert_eq!(
            hash_address(hex(v[3]), hex(v[4]), &address(v[5])),
            hex(v[6]),
            "{row}"
        );
        count += 1;
    }
    assert_eq!(count, 1100);
}

#[test]
fn overrides_stop_after_two_hops_even_on_cycles() {
    let pairs = [(USER, ALIAS), (ALIAS, OTHER), (OTHER, USER)];
    let mut ring = VecDeque::with_capacity(3);
    ring.push_back(pairs[2]);
    ring.push_front(pairs[1]);
    ring.push_front(pairs[0]);
    assert!(!ring.as_slices().1.is_empty());
    let tree = BTreeMap::from(pairs);
    for map in [Overrides::Ring(&ring), Overrides::Tree(&tree)] {
        assert_eq!(map.resolve(&USER), Some(OTHER));
        assert_eq!(map.resolve(&OTHER), Some(ALIAS));
        assert_eq!(map.resolve(&[8; 20]), None);
    }
    let row = AliasRow {
        hash: 0,
        key: USER,
        target: OTHER,
    };
    let one = AliasTable {
        rows: &[row],
        ..empty_table()
    };
    let empty = BTreeMap::new();
    let overrides = Overrides::Tree(&empty);
    assert_eq!(one.resolve(&overrides, USER), Ok(OTHER));
    assert_eq!(one.resolve(&overrides, ALIAS), Ok(ALIAS));
    let cycle = BTreeMap::from([(USER, ALIAS), (ALIAS, USER)]);
    assert_eq!(one.resolve(&Overrides::Tree(&cycle), USER), Ok(USER));
}

#[test]
fn probe_checks_candidates_before_empty_and_rejects_corruption() {
    let hash = hash_address(0, 0, &USER);
    let rows = [
        AliasRow {
            hash,
            key: OTHER,
            target: USER,
        },
        AliasRow {
            hash,
            key: USER,
            target: ALIAS,
        },
    ];
    let mut buckets = [0; 64];
    let mut controls = [0x80; 79];
    let start = hash as usize & 63;
    let hit = (start + 16 + 32 + 4) & 63;
    controls[start] = (hash >> 57) as u8;
    controls[(hit + 63) & 63] = 0xff;
    controls[hit] = (hash >> 57) as u8;
    controls.copy_within(..15, 64);
    buckets[hit] = 1;
    let tree = BTreeMap::new();
    let lookup = |buckets: &[usize], controls: &[u8]| {
        AliasTable {
            rows: &rows,
            buckets,
            controls,
            seeds: [0, 0],
        }
        .resolve(&Overrides::Tree(&tree), USER)
    };
    assert_eq!(lookup(&buckets, &controls), Ok(ALIAS));
    assert_eq!(lookup(&buckets, &[0xff; 79]), Ok(USER));
    assert_eq!(lookup(&buckets, &[0x80; 79]), Err(AliasError::NoTerminator));
    assert_eq!(
        lookup(&buckets[..63], &controls),
        Err(AliasError::InvalidLayout)
    );
    assert_eq!(
        lookup(&buckets, &controls[..78]),
        Err(AliasError::InvalidLayout)
    );
    buckets[hit] = 2;
    assert_eq!(
        lookup(&buckets, &controls),
        Err(AliasError::IndexOutOfBounds(2))
    );
}

#[test]
fn special_address_iterator_and_half_open_endpoints() {
    let cases = include_str!(
        "../../../research/work-items/RE-021-scaled-precompile-route-115/iterator-cases.json"
    );
    let mut count = 0;
    for key in cases
        .lines()
        .filter_map(|l| l.trim().strip_prefix("\"key_hex\": \""))
    {
        let value = address(&key[..40]);
        assert!(is_special_address(&value), "{value:x?}");
        count += 1;
    }
    assert_eq!(count, 30);
    assert!(!is_special_address(&[0; 20]));
    for (prefix, start, end) in [
        (0x20, 0, 99999u64),
        (0x32, 0, 99999),
        (0x50, 0, 99999),
        (0x30, 0, 1000000),
        (0x31, 0, 1000000),
        (0x40, 1, 2000),
    ] {
        for val in [0, start, end - 1, end, end + 1] {
            let mut addr = [0; 20];
            addr[0] = prefix;
            addr[12..].copy_from_slice(&val.to_be_bytes());
            assert_eq!(is_special_address(&addr), (start..end).contains(&val));
            addr[11] = 1;
            assert!(!is_special_address(&addr));
        }
    }
}

#[test]
fn frozen_then_approval_then_class_and_first_assignment() {
    let mut s = state();
    let pair = Market(Spot(0));
    let dex = Market(Perp(10000));
    s.spot.frozen[1] = Some(BTreeSet::from([ALIAS]));
    assert_eq!(s.check(ALIAS, [dex, pair].into(), false), Err(0x16e));
    assert_eq!(s.check(ALIAS, [Token(1), Dex(1)].into(), false), Err(0x16e));
    assert_eq!(s.check(USER, [dex, pair].into(), true), Err(0x19d));
    s.spot.frozen[1] = None;
    assert_eq!(s.check(ALIAS, [dex].into(), false), Err(0x120));
    assert_eq!(s.check(ALIAS, [Token(2), dex].into(), true), Err(0x19f));
    assert_eq!(s.check(ALIAS, [pair, Token(0)].into(), false), Ok(()));
    assert_eq!(s.users[&ALIAS], None);
    assert_eq!(s.check(ALIAS, [dex, Explicit(true)].into(), true), Ok(()));
    assert_eq!(s.users[&ALIAS], Some(false));
    for key in [Dex(0), Market(Spot(1)), Token(2), Outcome, Explicit(false)] {
        assert_eq!(s.check(ALIAS, [key].into(), true), Err(0x1a0));
        assert_eq!(s.check(USER, [key].into(), false), Err(0x36));
        assert_eq!(s.check([0; 20], [key].into(), false), Ok(()));
        assert_eq!(s.check([0x55; 20], [key].into(), false), Ok(()));
    }
    s.users.insert(USER, None);
    assert_eq!(s.check(USER, [Outcome].into(), false), Ok(()));
    assert_eq!(s.users[&USER], Some(true));
    assert_eq!(s.check(USER, [Explicit(true)].into(), false), Err(0x1a0));
    assert_eq!(s.users.len(), 2);
}

#[test]
fn every_selector_and_classifier_table_entry() {
    let table =
        include_str!("../../../research/work-items/action-dispatch-tag-tables-115/arms.tsv");
    let state = state();
    let selector = SelectorState {
        deposit_token: Some(2),
        token_names: BTreeMap::from([(vec![], 1)]),
        ..Default::default()
    };
    let inner_bytes = bytes(18);
    let inner = ActionView::inline(&inner_bytes);
    let mut tested = 0;
    for row in table.lines().skip(1) {
        let v: Vec<_> = row.split('\t').collect();
        let i = v[1].parse().unwrap();
        let mut data = bytes(i);
        if v[4] == "scalar" || v[4] == "byte" {
            data[hex(v[5]) as usize] = 1;
        }
        let mut a = ActionView::inline(&data);
        a.inner = Some(&inner);
        assert_eq!(a.arm().unwrap().canonical_tag, hex(v[2]));
        if v[0] == "classifier" {
            assert_eq!(a.reducing(), Ok(v[4] != "false"), "{row}");
        } else {
            let expected: Selection = match v[4] {
                "empty" | "nest" | "vec" => Selection::new(),
                "scalar" => [Market(Perp(1))].into(),
                "special" => [Dex(0), Token(0)].into(),
                "fwd8" => match i {
                    2..=4 => Selection::new(),
                    29 => [Token(1)].into(),
                    57 | 71 => [Token(0)].into(),
                    62 | 91 => [Token(2)].into(),
                    68 => [Explicit(false)].into(),
                    69 | 75 | 81 => [Dex(0), Token(1)].into(),
                    79 | 88 | 90 => [Outcome].into(),
                    _ => [Dex(0)].into(),
                },
                _ => panic!("{row}"),
            };
            assert_eq!(
                selector.select(&a, &state, unexpected),
                Ok(expected),
                "{row}"
            );
        }
        tested += 1;
    }
    assert_eq!(tested, 184);
}

#[test]
fn vector_layouts_and_nested_reduction() {
    let state = state();
    let selector = SelectorState::default();
    for (i, stride, at, flag) in [
        (2, 80, 56, Some(78)),
        (3, 16, 8, None),
        (4, 20, 16, None),
        (14, 56, 32, Some(54)),
    ] {
        let mut data = bytes(i);
        put(&mut data, 24, 3);
        let mut rows = vec![0u8; 3 * stride];
        rows[at..at + 4].copy_from_slice(&10_000u32.to_le_bytes());
        if let Some(f) = flag {
            rows[f] = 1;
            rows[f + stride] = 1;
        }
        let mut inner = ActionView::inline(&data);
        inner.rows = &rows;
        let outer = bytes(52);
        let mut middle = ActionView::inline(&outer);
        middle.inner = Some(&inner);
        let mut action = ActionView::inline(&outer);
        action.inner = Some(&middle);
        assert_eq!(action.reducing(), Ok(flag.is_none()));
        assert_eq!(
            selector.select(&action, &state, unexpected),
            Ok([Market(Spot(0)), Market(Perp(0))].into())
        );
        let bad = ActionView {
            rows: &rows[..stride],
            ..inner
        };
        assert_eq!(selector.select(&bad, &state, unexpected), Err(InvalidRows));
        put(&mut data, 24, 10_001);
        let oversized = ActionView::inline(&data);
        if i != 14 {
            assert_eq!(oversized.reducing(), Ok(true));
            assert_eq!(
                selector.select(&oversized, &state, unexpected),
                Err(Rejected(0x158))
            );
        } else {
            assert_eq!(oversized.reducing(), Err(InvalidRows));
        }
        put(&mut data, 24, 10_000);
        let rows = vec![1; stride * 10000];
        let legal = ActionView {
            rows: &rows,
            ..ActionView::inline(&data)
        };
        assert_eq!(legal.reducing(), Ok(true));
        assert!(matches!(
            selector.select(&legal, &state, unexpected),
            Err(AssetOutOfRange(_))
        ));
    }
    assert_eq!(ActionView::inline(&bytes(52)).reducing(), Err(MissingInner));
    assert_eq!(
        classify_action_tag(&ClassifierAction::Leaf {
            tag: 0xba,
            flag_byte: false,
            order_flags: &[]
        }),
        None
    );
    assert_eq!(ActionView::inline(&[0; 7]).arm(), Err(Truncated));
    assert_eq!(
        ActionView::inline(&[255; 8]).arm(),
        Err(InvalidTag(u64::MAX))
    );
    let niche = [0; 8];
    assert_eq!(
        ActionView::inline(&niche).arguments(),
        Ok(HandlerArgs::Borrowed(&niche))
    );
    let mut words = bytes(35);
    put(&mut words, 8, 5);
    put(&mut words, 16, 0xfedc_ba98_0123_4567);
    assert_eq!(
        ActionView::inline(&words).arguments(),
        Ok(HandlerArgs::Values(5, Some(0x1234567)))
    );
    assert_eq!(ActionView::inline(&words[..19]).arguments(), Err(Truncated));
}

#[test]
fn canonical_market_round_trip() {
    let s = state();
    let mut r = SelectorState::default();
    assert_eq!(r.market(&s, 9999), Ok(Perp(9999)));
    assert_eq!(r.market(&s, 10000), Ok(Spot(0)));
    for n in [10001, 10002, 109999, 100000000] {
        assert_eq!(r.market(&s, n), Err(Rejected(0x195)));
    }
    assert_eq!(r.market(&s, 110000), Ok(Perp(10000)));
    assert_eq!(r.market(&s, 110002), Err(AssetOutOfRange(10002)));
    r.outcomes.insert((10, 1), 1);
    assert_eq!(r.market(&s, 100000101), Err(Rejected(0x195)));
    r.token_outcomes.insert(2, (10, 1));
    assert_eq!(r.market(&s, 100000101), Ok(Spot(1)));
    assert_eq!(r.market(&s, 100000102), Err(Rejected(0x195)));
}

#[test]
fn send_asset_lookup_and_error_order() {
    let s = state();
    let mut r = SelectorState::default();
    r.token_names.insert(b"token".to_vec(), 2);
    for i in [69, 81] {
        let mut data = bytes(i);
        for (at, n) in [(0x30, 4), (0x48, 4), (0x60, 5)] {
            put(&mut data, at, n);
        }
        let strings: &[(usize, &[u8])] = &[(0x20, b"abcd"), (0x38, b"spot"), (0x50, b"token")];
        let a = ActionView {
            strings,
            ..ActionView::inline(&data)
        };
        assert_eq!(r.select(&a, &s, unexpected), Ok([Token(2), Dex(1)].into()));
        r.sends_disabled = true;
        assert_eq!(r.select(&a, &s, unexpected), Err(Rejected(0x108)));
        let bad = ActionView {
            strings: &[(0x20, b"ABCD"), (0x38, b"spot"), (0x50, b"token")],
            ..a
        };
        assert_eq!(r.select(&bad, &s, unexpected), Err(Rejected(0x156)));
        put(&mut data, 0x60, 101);
        let too_long = ActionView {
            strings,
            ..ActionView::inline(&data)
        };
        assert_eq!(r.select(&too_long, &s, unexpected), Err(Rejected(0x158)));
        r.sends_disabled = false;
    }
    let mut data = bytes(75);
    put(&mut data, 0x48, 101);
    assert_eq!(
        r.select(&ActionView::inline(&data), &s, unexpected),
        Err(Rejected(0x107))
    );
    r.token_names.insert(vec![], 1);
    assert_eq!(
        r.select(&ActionView::inline(&data), &s, unexpected),
        Err(Rejected(0x158))
    );
    let mut d = bytes(71);
    for (at, n) in [(8, 1), (16, 1), (24, 1), (32, 1), (40, 2)] {
        put(&mut d, at, n);
    }
    assert_eq!(
        r.select(&ActionView::inline(&d), &s, unexpected),
        Ok([Dex(1), Token(2)].into())
    );
    put(&mut d, 40, 3);
    assert_eq!(
        r.select(&ActionView::inline(&d), &s, unexpected),
        Err(Rejected(0xfa))
    );
    put(&mut d, 32, 2);
    assert_eq!(
        r.select(&ActionView::inline(&d), &s, unexpected),
        Err(Rejected(0x156))
    );
}

#[test]
fn deployment_coin_headers_precede_market_resolution() {
    let selector = SelectorState::default();
    let state = state();
    for (kind, header) in [(3, 0x10), (15, 0x28)] {
        let mut data = bytes(68);
        data[8] = kind;
        // Poison the other kind's length to distinguish the two payload bases.
        put(&mut data, if kind == 3 { 0x38 } else { 0x20 }, u64::MAX);
        for len in [100, 101, u64::MAX] {
            put(&mut data, header + 16, len);
            let action = ActionView::inline(&data);
            if len == 100 {
                let result = selector.select(&action, &state, |target, payload| {
                    assert_eq!(target, 0x2c4faf0);
                    assert_eq!(payload, &data[header..]);
                    Ok(10_001)
                });
                assert_eq!(result, Ok([Explicit(true)].into()));
            } else {
                assert_eq!(
                    selector.select(&action, &state, unexpected),
                    Err(Rejected(0x158))
                );
            }
        }
        let short = ActionView::inline(&data[..header + 23]);
        assert_eq!(selector.select(&short, &state, unexpected), Err(Truncated));
    }
}

#[test]
fn deployment_map_headers_precede_dex_resolution() {
    let selector = SelectorState::default();
    let state = state();
    for (kind, target) in [
        (6, 0x2c66a20),
        (7, 0x2c66fe0),
        (8, 0x2c66730),
        (9, 0x2c66730),
        (10, 0x2c66730),
        (12, 0x2c672c0),
        (13, 0x2c66d00),
    ] {
        let mut data = bytes(68);
        data[8] = kind;
        put(&mut data, 0x20, u64::MAX);
        for count in [1, 10_000] {
            put(&mut data, 0x28, count);
            let result = selector.select(&ActionView::inline(&data), &state, |va, payload| {
                assert_eq!(va, target);
                assert_eq!(payload, &data[0x10..]);
                Err(Rejected(0x156))
            });
            assert_eq!(result, Err(Rejected(0x156)));
        }
        for (count, code) in [(10_001, 0x158), (u64::MAX, 0x158), (0, 0xf8)] {
            put(&mut data, 0x28, count);
            let action = ActionView::inline(&data);
            assert_eq!(
                selector.select(&action, &state, unexpected),
                Err(Rejected(code))
            );
        }
        let short = ActionView::inline(&data[..0x2f]);
        assert_eq!(selector.select(&short, &state, unexpected), Err(Truncated));
    }
}

#[test]
fn deployment_subtable_and_class_conflict() {
    let s = state();
    let r = SelectorState::default();
    for kind in 0..18 {
        let mut d = bytes(68);
        d[8] = kind;
        let offset = match kind {
            0 | 1 | 17 => 0x80,
            2 => 0x50,
            4 | 11 | 14 | 16 => 0x10,
            5 => 0x20,
            _ => 0,
        };
        if offset != 0 {
            put(&mut d, offset + 16, 4);
        } else if matches!(kind, 6..=10 | 12 | 13) {
            put(&mut d, 0x28, 1);
        }
        let a = ActionView {
            strings: &[(offset, b"abcd")],
            ..ActionView::inline(&d)
        };
        let result = r.select(&a, &s, |target, payload| {
            assert_eq!(offset, 0);
            assert_eq!(payload.len(), if kind == 15 { 0x78 } else { 0x90 });
            Ok(if target == 0x2c4faf0 { 10001 } else { 1 })
        });
        let mut expected = Selection::from([Explicit(true)]);
        if kind == 16 {
            expected.insert(Explicit(false));
        }
        assert_eq!(result, Ok(expected), "{kind}");
    }
    let mut d = bytes(68);
    d[8] = 18;
    assert_eq!(
        r.select(&ActionView::inline(&d), &s, unexpected),
        Err(InvalidDeployment(18))
    );
}

#[test]
fn effective_user_checks_and_original_user_effects() {
    let mut s = state();
    let r = SelectorState::default();
    let tree = BTreeMap::from([(USER, ALIAS)]);
    let restricted = BTreeSet::from([ALIAS]);
    let mut gate = Admission {
        overrides: Overrides::Tree(&tree),
        aliases: empty_table(),
        restricted: &restricted,
        selector: &r,
        state: &mut s,
        accounts: &mut Default::default(),
    };
    let mut ctx = HandlerContext::default();
    assert_eq!(
        gate.admit(&ActionView::inline(&bytes(7)), USER, unexpected),
        Err(Rejected(0x120))
    );
    let mut d = bytes(35);
    put(&mut d, 16, 110000);
    assert_eq!(
        gate.handle(ActionView::inline(&d), USER, &ctx, unexpected, |call| (
            call.original,
            call.effective
        )),
        Ok(HandlerResult::Forwarded((USER, ALIAS)))
    );
    assert_eq!(gate.state.users[&ALIAS], Some(false));
    let unrestricted = BTreeSet::new();
    gate.restricted = &unrestricted;
    let mut evm = bytes(65);
    evm[8] = 1;
    assert_eq!(
        gate.handle(ActionView::inline(&evm), USER, &ctx, unexpected, |_| ()),
        Err(Rejected(0x92))
    );
    ctx.evm_enabled = true;
    for flag in [1, 2] {
        evm[8] = flag;
        assert_eq!(
            gate.handle(ActionView::inline(&evm), USER, &ctx, unexpected, |_| ()),
            Ok(HandlerResult::Success)
        );
        assert_eq!(gate.state.evm_users, BTreeMap::from([(USER, 1)]));
    }
    assert_eq!(
        gate.handle(
            ActionView::inline(&bytes(0)),
            USER,
            &ctx,
            unexpected,
            |_| ()
        ),
        Ok(HandlerResult::Success)
    );
}

#[test]
fn local_guards_at_exact_thresholds() {
    let mut s = state();
    s.users.insert(USER, None);
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::new()),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &SelectorState::default(),
        state: &mut s,
        accounts: &mut Default::default(),
    };
    let mut ctx = HandlerContext::default();
    let mut handle = |a: &[u8], ctx: &HandlerContext| {
        gate.handle(ActionView::inline(a), USER, ctx, unexpected, |c| {
            c.arm.index
        })
    };
    for (i, offset) in [
        (18, 16),
        (34, 40),
        (35, 8),
        (56, 16),
        (61, 40),
        (66, 8),
        (70, 8),
    ] {
        let mut d = bytes(i);
        put(&mut d, 8, 1);
        put(&mut d, offset, LIMIT - 1);
        let expected = match i {
            18 => Err(MissingTime), // In range, but the request core needs the exchange clock.
            34 | 61 => Err(Rejected(0x10a)), // Missing native token, past the amount guard.
            66 => Err(Rejected(0x154)), // The subsequent product overflows.
            70 => Err(MissingSummary([0; 20])),
            _ => Ok(HandlerResult::Forwarded(i)),
        };
        assert_eq!(handle(&d, &ctx), expected);
        put(&mut d, offset, LIMIT);
        assert_eq!(
            handle(&d, &ctx),
            Err(Overflow(if i == 18 { 1 } else { LIMIT }))
        );
    }
    for i in [15, 19, 26, 53, 54] {
        let mut d = bytes(i);
        let last = if i == 53 { 1000 } else { 100 };
        put(&mut d, 24, last);
        assert_eq!(handle(&d, &ctx), Err(InvalidReference(8)));
        put(&mut d, 24, last + 1);
        assert_eq!(handle(&d, &ctx), Err(Rejected(0x158)));
    }
    ctx.mode_b9a = 3;
    for i in [50, 63, 64, 67] {
        assert_eq!(handle(&bytes(i), &ctx), Err(Rejected(0x91)));
    }
    ctx.flag_37d9 = true;
    assert_eq!(handle(&bytes(67), &ctx), Ok(HandlerResult::Forwarded(67)));
    let mut d = bytes(33);
    d[0x38..0x4c].copy_from_slice(&OTHER);
    ctx.transfer_classes.extend([(USER, 3), (OTHER, 4)]);
    assert_eq!(handle(&d, &ctx), Err(Rejected(0x185)));
    ctx.flag_7b9 = true;
    assert_eq!(handle(&d, &ctx), Err(Rejected(0x185)));
    ctx.flag_7b8 = true;
    assert_eq!(
        handle(&d, &ctx),
        Err(InvalidSubAccountTransfer {
            from: OTHER,
            to: USER,
        })
    );
}

#[test]
fn typed_classifier_agrees_with_nested_and_row_predicates() {
    use action_dispatch::dispatch::{Action, Modification, Nested, OrderRow, Rows, TwapRequest};
    type Typed = Action<(), ()>;
    let change = |flag| Modification {
        prefix: [0; 78],
        flag,
        tail: 0,
    };
    let order = |flag| OrderRow {
        prefix: [0; 54],
        flag,
        tail: 0,
    };
    let nested = |inner| {
        Typed::MultiSig(Nested {
            prefix: [0; 3],
            inner: Box::new(inner),
        })
    };
    for action in [
        Typed::Cancel(()),
        Typed::CancelByCloid(()),
        Typed::ScheduleCancel([1, 2]),
        Typed::TwapCancel((1, 2)),
        Typed::Order(Rows(vec![])),
        Typed::BatchModify(Rows(vec![])),
    ] {
        assert_eq!(nested(nested(action)).reduction_flag(), 1);
    }
    for flag in [false, true] {
        for action in [
            Typed::Modify(change(flag)),
            Typed::TwapOrder(TwapRequest {
                prefix: [0; 77],
                flag,
            }),
            Typed::Order(Rows(vec![order(true), order(flag)])),
            Typed::BatchModify(Rows(vec![change(flag), change(true)])),
        ] {
            assert_eq!(nested(action).reduction_flag(), flag as u8);
        }
    }
    for count in [10_000, 10_001] {
        let rows = (0..count).map(|_| change(false)).collect();
        assert_eq!(
            Typed::BatchModify(Rows(rows)).reduction_flag(),
            (count > 10_000) as u8
        );
    }
    assert_eq!(Typed::VoteGlobal(()).reduction_flag(), 0);
    assert_eq!(Typed::TrailingStopOrder(()).reduction_flag(), 0);
}

fn local(
    gate: &mut Admission<'_>,
    user: Address,
    i: usize,
    text: &[u8],
) -> Result<HandlerResult<()>, DispatchError> {
    let mut d = bytes(i);
    put(&mut d, 24, text.len() as u64);
    if i == 54 {
        d[0x48..0x5c].copy_from_slice(&OTHER);
    }
    let ctx = HandlerContext {
        now: action_dispatch::set_referrer::Moment::new(719_164, 0, 3),
        ..Default::default()
    };
    let a = ActionView {
        strings: &[(8, text)],
        ..ActionView::inline(&d)
    };
    gate.handle(a, user, &ctx, unexpected, |_| {
        panic!("unexpected forwarding")
    })
}

#[test]
fn text_wrappers_count_bytes_after_both_prior_key_checks() {
    let restricted = BTreeSet::from([ALIAS]);
    let empty = BTreeSet::new();
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &restricted,
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let long = "é".repeat(50) + "x";
    for arm in [15, 19, 26] {
        gate.restricted = &restricted;
        assert_eq!(
            local(&mut gate, USER, arm, long.as_bytes()),
            Err(Rejected(0x120))
        );
        gate.restricted = &empty;
        assert_eq!(
            local(&mut gate, USER, arm, long.as_bytes()),
            Err(Rejected(0x158))
        );
        // At exactly 100 bytes the borrowed text is consumed. A broken
        // UTF-8 referent isolates this boundary from each writer's policy.
        assert_eq!(
            local(&mut gate, USER, arm, &[0xff; 100]),
            Err(InvalidText(8))
        );
    }
    assert!(gate.accounts.referrals.referrers.is_empty());
    assert!(gate.accounts.names.is_empty());
    assert!(gate.accounts.referred.is_empty());
}

#[test]
fn names_and_referrals_share_state_across_actions() {
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    assert_eq!(local(&mut gate, USER, 19, b"hi"), Err(Rejected(0xe3)));
    assert_eq!(
        local(&mut gate, USER, 19, b"name"),
        Ok(HandlerResult::Success)
    );
    assert_eq!(gate.accounts.names[&USER], "name");
    assert_eq!(local(&mut gate, USER, 19, b"name"), Err(Rejected(0xe4)));
    assert_eq!(local(&mut gate, USER, 19, b""), Ok(HandlerResult::Success));
    assert!(gate.accounts.names.is_empty());
    assert_eq!(local(&mut gate, USER, 19, &[0xff]), Err(InvalidText(8)));
    assert_eq!(local(&mut gate, USER, 15, &[1; 101]), Err(Rejected(0x158)));
    assert_eq!(local(&mut gate, USER, 15, b"Key"), Err(Rejected(0xa9)));
    gate.accounts
        .referrals
        .volume_rows
        .insert(USER, BTreeMap::from([(0, 1_000_000)]));
    assert_eq!(
        local(&mut gate, USER, 15, b"Key"),
        Ok(HandlerResult::Success)
    );
    assert_eq!(local(&mut gate, USER, 15, b"Key"), Err(Rejected(0xa8)));
    assert_eq!(local(&mut gate, USER, 26, b"Key"), Err(Rejected(0xa2)));
    assert_eq!(local(&mut gate, OTHER, 26, b"key"), Err(Rejected(0xa6)));
    assert!(!gate.accounts.referred.contains_key(&OTHER));
    assert_eq!(local(&mut gate, OTHER, 26, b"Key"), Err(Rejected(0xa5)));
    assert_eq!(gate.accounts.referred[&OTHER].referrer, None);
    gate.accounts.referral_period_ms = 86_400_000;
    assert_eq!(
        local(&mut gate, OTHER, 26, b"Key"),
        Ok(HandlerResult::Success)
    );
    assert_eq!(local(&mut gate, OTHER, 26, b"Key"), Err(Rejected(0xa3)));
    assert_eq!(gate.accounts.referred[&OTHER].referrer, Some(USER));
    let owner = &gate.accounts.referrals.referrers[&USER];
    assert_eq!((owner.bucket, owner.remaining), (1, 999));
    assert_eq!(owner.history[&OTHER][1..], [0, 3]);
}

#[test]
fn percentage_fallback_integrality_and_signed_bounds() {
    use action_dispatch::accounts::builder_fee;
    for (text, n) in [
        ("0%", 0),
        ("0.001%", 1),
        ("0.2500%", 250),
        ("1e-3%", 1),
        ("9223372036854775.806%", i64::MAX as u64 - 1),
    ] {
        assert_eq!(builder_fee(text), Ok(n), "{text}");
    }
    for invalid in [
        "",
        "%",
        "0",
        "0.0001%",
        "-1%",
        "NaN%",
        "inf%",
        "1%%",
        "9223372036854775.807%",
    ] {
        assert_eq!(builder_fee(invalid), Err(Rejected(0x13b)), "{invalid}");
    }
}

#[test]
fn both_approval_forms_reach_one_writer_and_zero_bypasses_summary() {
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut sys = bytes(70);
    sys[16..36].copy_from_slice(&OTHER);
    for summary in [-1, 99_999_999] {
        gate.accounts.builder_summaries.insert(OTHER, summary);
        assert_eq!(local(&mut gate, USER, 54, b"1%"), Err(Rejected(0x138)));
        assert!(gate.accounts.approvals.is_empty());
    }
    gate.accounts.builder_summaries.insert(OTHER, 100_000_000);
    assert_eq!(
        local(&mut gate, USER, 54, b"1%"),
        Ok(HandlerResult::Success)
    );
    assert_eq!(gate.accounts.approvals[&USER][&OTHER], 1000);
    put(&mut sys, 8, 13);
    let apply = |gate: &mut Admission<'_>, data: &[u8]| {
        gate.handle(
            ActionView::inline(data),
            USER,
            &HandlerContext::default(),
            unexpected,
            |_| (),
        )
    };
    assert_eq!(apply(&mut gate, &sys), Ok(HandlerResult::Success));
    assert_eq!(gate.accounts.approvals[&USER][&OTHER], 13);
    gate.accounts
        .approvals
        .get_mut(&USER)
        .unwrap()
        .extend((10..20).map(|i| ([i; 20], 5)));
    assert_eq!(apply(&mut gate, &sys), Err(Rejected(0x13c)));
    gate.state.dexes.clear();
    gate.accounts.builder_summaries.clear();
    assert_eq!(apply(&mut gate, &sys), Err(MissingDexRoot));
    put(&mut sys, 8, 0);
    assert_eq!(apply(&mut gate, &sys), Ok(HandlerResult::Success));
    assert!(!gate.accounts.approvals[&USER].contains_key(&OTHER));
}

#[test]
fn reward_writer_credits_original_once() {
    use action_dispatch::claim_rewards::Row;
    use clearinghouse::spot_clearinghouse::SpotTokenSpec;
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    assert_eq!(local(&mut gate, USER, 5, b""), Err(Rejected(0xaa)));
    gate.accounts.rewards.spot.tokens.push(SpotTokenSpec {
        name: "USDC".into(),
        sz_decimals: 0,
        wei_decimals: 0,
    });
    gate.accounts.rewards.rows.insert(
        USER,
        vec![Row {
            key: 0,
            pending: 100_000_000,
            claimed: u64::MAX - 1,
        }],
    );
    assert_eq!(local(&mut gate, USER, 5, b""), Ok(HandlerResult::Success));
    assert_eq!(gate.accounts.rewards.rows[&USER][0].claimed, u64::MAX);
    assert_eq!(
        gate.accounts.rewards.credited_tokens[&USER],
        BTreeSet::from([0])
    );
    assert_eq!(gate.state.users[&USER], None);
    assert_eq!(gate.state.user_value[&USER], 100);
    assert!(!gate.accounts.rewards.spot.user_states.contains_key(&ALIAS));
    assert_eq!(local(&mut gate, USER, 5, b""), Err(Rejected(0xaa)));
    assert_eq!(
        gate.accounts.rewards.spot.user_states[&USER][&0].total,
        100_000_000
    );
}

#[test]
fn stream_checks_the_original_key_before_the_length_and_rate() {
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let now = action_dispatch::set_referrer::Moment::new(719_166, 45, 9).unwrap();
    let mut ctx = HandlerContext {
        validators: BTreeSet::from([USER]),
        stream_members: BTreeSet::from([ALIAS]),
        ..Default::default()
    };
    let submit = |gate: &mut Admission<'_>, ctx: &HandlerContext, text: &[u8]| {
        let mut data = bytes(22);
        put(&mut data, 0x18, text.len() as u64);
        let action = ActionView {
            strings: &[(8, text)],
            ..ActionView::inline(&data)
        };
        gate.handle(action, USER, ctx, unexpected, |_| -> () {
            panic!("stream must write its local row")
        })
    };
    assert_eq!(submit(&mut gate, &ctx, &[0; 101]), Err(Rejected(0x95)));
    ctx.stream_members.insert(USER);
    assert_eq!(submit(&mut gate, &ctx, b"1"), Err(MissingTime));
    ctx.now = Some(now);
    for (input, error) in [
        (&[0; 101][..], Rejected(0x158)),
        (&[b'x'; 100], Rejected(0xb0)),
        (b"", Rejected(0xb0)),
        (b"NaN", Rejected(0xb0)),
        (b"-0.00001", Rejected(0x155)),
        (b"1.00001", Rejected(0x155)),
        (&[0xff], InvalidText(8)),
    ] {
        assert_eq!(submit(&mut gate, &ctx, input), Err(error));
        assert!(gate.accounts.validator_rates.is_empty());
    }
    for (text, rate) in [("0", 0.0), ("1", 1.0), ("2.5e-1", 0.25), ("-0", 0.0)] {
        assert_eq!(
            submit(&mut gate, &ctx, text.as_bytes()),
            Ok(HandlerResult::Success)
        );
        assert_eq!(
            gate.accounts.validator_rates,
            BTreeMap::from([(USER, (rate, now))])
        );
    }
    let later = action_dispatch::set_referrer::Moment::new(719_166, 46, 9).unwrap();
    ctx.now = Some(later);
    assert_eq!(
        submit(&mut gate, &ctx, b"0.875"),
        Ok(HandlerResult::Success)
    );
    assert_eq!(submit(&mut gate, &ctx, b"-1"), Err(Rejected(0x155)));
    assert_eq!(
        gate.accounts.validator_rates,
        BTreeMap::from([(USER, (0.875, later))])
    );
    assert!(gate.accounts.validator_status.is_empty());
}

#[test]
fn oracle_uses_original_key_and_an_inclusive_two_and_a_half_second_deadline() {
    use action_dispatch::set_referrer::Moment;
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut d = bytes(24);
    put(&mut d, 0x48, 1 << 63);
    put(&mut d, 0x60, 1 << 63);
    let mut context = HandlerContext::default();
    context.stream_members.insert(USER);
    context.validators.insert(ALIAS);
    let submit = |gate: &mut Admission<'_>, context: &HandlerContext, data: &[u8]| {
        gate.handle(
            ActionView::inline(data),
            USER,
            context,
            unexpected,
            |call| {
                assert_eq!((call.original, call.effective), (USER, ALIAS));
                let HandlerArgs::ReferenceOracle(update) = call.arguments else {
                    panic!()
                };
                assert_eq!(update.scalars, [None, None]);
                assert_eq!(update.input_counts, [0, 0]);
                assert_eq!(Some(update.now), context.now);
            },
        )
    };
    assert_eq!(submit(&mut gate, &context, &d), Err(Rejected(0x2c)));
    context.validators.insert(USER);
    assert_eq!(submit(&mut gate, &context, &d), Err(MissingTime));
    let then = Moment::new(719_166, 86_398, 900_000_000).unwrap();
    context.reference_oracle.previous.insert(ALIAS, then);
    context.now = Some(then);
    assert_eq!(
        submit(&mut gate, &context, &d),
        Ok(HandlerResult::Forwarded(()))
    );
    context.reference_oracle.previous.insert(USER, then);
    context.now = Moment::new(719_167, 1, 399_999_999);
    assert_eq!(submit(&mut gate, &context, &d), Err(Rejected(0x7c)));
    context.now = Moment::new(719_167, 1, 400_000_000);
    assert_eq!(
        submit(&mut gate, &context, &d),
        Ok(HandlerResult::Forwarded(()))
    );
    let end = Moment::new(95_745_399, 86_399, 999_999_999).unwrap();
    context.reference_oracle.previous.insert(USER, end);
    context.now = Moment::new(95_745_399, 86_399, 999_999_998);
    assert_eq!(submit(&mut gate, &context, &d), Err(Rejected(0x7c)));
    context.now = Some(end);
    assert_eq!(
        submit(&mut gate, &context, &d),
        Ok(HandlerResult::Forwarded(()))
    );
    gate.state.dexes.clear();
    assert_eq!(
        submit(&mut gate, &context, &d),
        Err(InvalidReference(0x7c8))
    );
}

#[test]
fn oracle_scalars_and_map_limits_precede_conversion_in_both_price_groups() {
    use action_dispatch::set_referrer::Moment;
    use l1_shared::decimal_scaler::Decimal96;
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::new()),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut context = HandlerContext {
        now: Moment::new(719_166, 0, 0),
        validators: BTreeSet::from([USER]),
        ..Default::default()
    };
    context.reference_oracle.dex_index = 3;
    context.reference_oracle.names = vec![b"B".to_vec(), b"A".to_vec(), b"A".to_vec()];
    let mut submit = |data: &[u8], strings: &[(usize, &[u8])], rows: &[u8]| {
        let action = ActionView {
            strings,
            rows,
            ..ActionView::inline(data)
        };
        gate.handle(action, USER, &context, unexpected, |call| {
            match call.arguments {
                HandlerArgs::ReferenceOracle(update) => update,
                _ => panic!(),
            }
        })
    };
    let mut d = bytes(24);
    put(&mut d, 0x20, 10_001);
    put(&mut d, 0x40, 10_001);
    put(&mut d, 0x60, 1 << 63);
    for (value, code) in [
        ("0.0000005", 0xad),
        ("-1", 0xad),
        ("bad", 0xb0),
        ("1", 0x158),
    ] {
        put(&mut d, 0x58, value.len() as u64);
        assert_eq!(
            submit(&d, &[(0x48, value.as_bytes())], &[]),
            Err(Rejected(code))
        );
    }
    put(&mut d, 0x48, 1 << 63);
    put(&mut d, 0x60, 0);
    put(&mut d, 0x70, 101);
    put(&mut d, 0x20, 0);
    put(&mut d, 0x40, 0);
    assert_eq!(submit(&d, &[], &[]), Err(Rejected(0x158)));
    put(&mut d, 0x60, 1 << 63);
    for offset in [0x20, 0x40] {
        put(&mut d, offset, 10_001);
        assert_eq!(submit(&d, &[], &[]), Err(Rejected(0x158)));
        put(&mut d, offset, 10_000);
        assert_eq!(submit(&d, &[], &[]), Err(InvalidRows));
        put(&mut d, offset, 0);
    }
    put(&mut d, 0x20, 2);
    put(&mut d, 0x40, 1);
    let mut rows = [0; 144];
    for i in 0..6 {
        put(&mut rows, i * 24 + 16, 1);
    }
    let b = d.len();
    put(&mut rows, 40, 101);
    assert_eq!(submit(&d, &[(b, b"X")], &rows), Err(Rejected(0x68)));
    assert_eq!(submit(&d, &[(b, b"A")], &rows), Err(Rejected(0x158)));
    put(&mut rows, 40, 1);
    let mut strings: [(usize, &[u8]); 8] = [
        (b, b"A"),
        (b + 24, b"1"),
        (b + 48, b"B"),
        (b + 72, b"2"),
        (b + 96, b"B"),
        (b + 120, b"3"),
        (0x48, b"0.0000015"),
        (0x60, b"0.0000025"),
    ];
    for off in [0x48, 0x60] {
        put(&mut d, off, 9);
        put(&mut d, off + 16, 9);
    }
    let HandlerResult::Forwarded(update) = submit(&d, &strings, &rows).unwrap() else {
        panic!()
    };
    assert_eq!(update.scalars, [Some(2), Some(2)]);
    assert_eq!(update.input_counts, [2, 1]);
    let value = |n| Decimal96::new(false, 0, n).unwrap();
    assert_eq!(
        update.prices[0],
        BTreeMap::from([(30_001, value(1)), (30_000, value(2))])
    );
    assert_eq!(update.prices[1], BTreeMap::from([(30_000, value(3))]));
    strings[2].1 = b"A";
    assert_eq!(submit(&d, &strings, &rows), Err(InvalidRows));
    strings[2].1 = b"B";
    strings[5].1 = b"x";
    assert_eq!(submit(&d, &strings, &rows), Err(Rejected(0xb0)));
}

#[test]
fn validator_status_is_keyed_by_original_in_the_central_switch() {
    use action_dispatch::router::route_action;
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let now = action_dispatch::set_referrer::Moment::new(719_166, 6, 9).unwrap();
    let mut ctx = HandlerContext {
        now: Some(now),
        validators: BTreeSet::from([ALIAS]),
        ..Default::default()
    };
    let mut d = bytes(23);
    d[8..29].copy_from_slice(&[5; 21]);
    d[29] = 99;
    assert_eq!(
        gate.handle(ActionView::inline(&d), USER, &ctx, unexpected, |_| ()),
        Err(Rejected(0x2c))
    );
    assert!(gate.accounts.validator_status.is_empty());
    ctx.validators.insert(USER);
    // The writer returns the old Option<Status> in a separate buffer.
    // Its 2 niche at +12 must never leak into the newly stored payload.
    // Include a malformed raw header since this copy has no tag branch.
    for (tag, value) in [(1, 5), (0, 7), (1, 9), (5, 5), (5, 7)] {
        d[8] = tag;
        d[28] = value;
        let mut ticks = 0;
        let action = ActionView::inline(&d);
        let outcome = route_action(
            0x9d,
            |_| panic!(),
            || {
                ticks += 1;
                (ticks, 1)
            },
            |arm| {
                assert_eq!(arm, action.arm().unwrap());
                gate.handle(action, USER, &ctx, unexpected, |_| ())
            },
        )
        .unwrap();
        assert_eq!(ticks, 2);
        assert_eq!(outcome.output, Ok(HandlerResult::Success));
        let mut expected = [5; 21];
        expected[0] = tag;
        expected[20] = value;
        assert_eq!(
            gate.accounts.validator_status,
            BTreeMap::from([(USER, (now, expected))])
        );
    }
    let signer = bytes(60);
    ctx.signers.extend([(1, USER), (0, ALIAS)]);
    assert_eq!(
        gate.handle(ActionView::inline(&signer), USER, &ctx, unexpected, |_| ()),
        Err(Rejected(0x99))
    );
    ctx.mode_b9a = 1;
    assert_eq!(
        gate.handle(ActionView::inline(&signer), USER, &ctx, unexpected, |_| ()),
        Ok(HandlerResult::Success)
    );
}

#[test]
fn spot_user_dusting_toggles_guard_the_original_address() {
    let restricted = BTreeSet::new();
    let disabled = SelectorState {
        sends_disabled: true,
        ..Default::default()
    };
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, USER)])),
        aliases: empty_table(),
        restricted: &restricted,
        selector: &disabled,
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let apply = |gate: &mut Admission<'_>, user, flag: u32| {
        let mut action = bytes(28);
        action[8..12].copy_from_slice(&flag.to_le_bytes());
        gate.handle(
            ActionView::inline(&action),
            user,
            &HandlerContext::default(),
            unexpected,
            |_| panic!("dusting forwarded"),
        )
    };
    assert_eq!(apply(&mut gate, USER, 1), Err(Rejected(0x1c)));
    assert_eq!(apply(&mut gate, OTHER, 1), Err(Rejected(0x108)));
    let selector = SelectorState::default();
    gate.selector = &selector;
    let overrides = BTreeMap::new();
    gate.overrides = Overrides::Tree(&overrides);
    assert_eq!(apply(&mut gate, USER, 0), Err(Rejected(0x148)));
    assert_eq!(apply(&mut gate, USER, 3), Err(Rejected(0x148)));
    assert_eq!(
        apply(&mut gate, USER, 0x101),
        Ok(HandlerResult::<()>::Success)
    );
    assert_eq!(apply(&mut gate, USER, 1), Err(Rejected(0x147)));
    assert_eq!(apply(&mut gate, OTHER, 3), Ok(HandlerResult::Success));
    assert_eq!(apply(&mut gate, USER, 2), Ok(HandlerResult::Success));
    assert_eq!(apply(&mut gate, USER, 0), Err(Rejected(0x148)));
    assert_eq!(
        gate.accounts.rewards.spot.spot_dusting_opted_out_users,
        BTreeSet::from([OTHER])
    );
    assert_eq!(apply(&mut gate, OTHER, 0), Ok(HandlerResult::Success));
    assert!(gate
        .accounts
        .rewards
        .spot
        .spot_dusting_opted_out_users
        .is_empty());
}

#[test]
fn spot_user_distinguishes_a_retained_empty_root_from_a_fresh_set() {
    // Arm 28 in the central router. Exercise all byte values at +8,
    // including raw inputs outside the canonical Boolean pair.
    let selector = SelectorState::default();
    let overrides = BTreeMap::new();
    let ctx = HandlerContext::default();
    let cases = include_str!(
        "../../../research/work-items/RE-010-node115-spot-user-retained-root/flags.tsv"
    );
    assert_eq!(cases.lines().count(), 257);
    for (flag, expected) in cases.lines().skip(1).enumerate() {
        let mut row = expected.split('\t').map(|w| w.parse::<u16>().unwrap());
        assert_eq!(row.next(), Some(flag as u16));
        for setup in [0, 1, 2, 3] {
            let mut gate = Admission {
                overrides: Overrides::Tree(&overrides),
                aliases: empty_table(),
                restricted: &BTreeSet::new(),
                selector: &selector,
                state: &mut state(),
                accounts: &mut Default::default(),
            };
            let mut apply = |user, mode| {
                let mut action = bytes(28);
                action[8] = mode;
                match gate.handle(ActionView::inline(&action), user, &ctx, unexpected, |_| ()) {
                    Ok(HandlerResult::Success) => 0,
                    Err(Rejected(tag)) => tag,
                    other => panic!("unexpected SpotUser reply {other:?}"),
                }
            };
            if setup != 0 {
                assert_eq!(apply(if setup == 3 { OTHER } else { USER }, 1), 0);
            }
            if setup == 1 {
                assert_eq!(apply(USER, 0), 0);
            }
            let reply = apply(USER, flag as u8);
            assert_eq!(reply, row.next().unwrap(), "setup {setup}, byte {flag}");
            let members = &gate.accounts.rewards.spot.spot_dusting_opted_out_users;
            let mask = u16::from(members.contains(&USER)) + 2 * u16::from(members.contains(&OTHER));
            assert_eq!(mask, row.next().unwrap(), "setup {setup}, byte {flag}");
        }
        assert_eq!(row.next(), None);
    }
}

#[test]
fn agents_and_fee_reassessment_forward_transformed_inputs() {
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    for (index, expected) in [
        (64, HandlerArgs::ReassessFees([0xf6401a, 0, 0])),
        (
            72,
            HandlerArgs::AgentAbstraction {
                mode: 2,
                flag: false,
            },
        ),
        (
            78,
            HandlerArgs::AgentAbstraction {
                mode: 5,
                flag: false,
            },
        ),
    ] {
        let mut a = bytes(index);
        put(&mut a, 8, 0x0102_0305);
        let result = gate.handle(
            ActionView::inline(&a),
            USER,
            &HandlerContext::default(),
            unexpected,
            |call| {
                assert_eq!(call.original, USER);
                assert_eq!(call.effective, ALIAS);
                assert_eq!(call.arguments, expected);
                if index == 78 {
                    assert_eq!(
                        call.action.arguments(),
                        Ok(HandlerArgs::Values(0x0102_0305, None))
                    );
                }
            },
        );
        assert_eq!(result, Ok(HandlerResult::Forwarded(())));
    }
}

#[test]
fn token_delegate_preserves_the_caller_and_raw_undelegate_mode() {
    use node115_staking::{
        ActiveValidatorStake, DelegationError, JailingTime, ValidatorDelegationInfo,
    };
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &SelectorState::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let run = |g: &mut Admission<'_>, raw: &[u8], ctx: &HandlerContext| {
        g.handle(ActionView::inline(raw), USER, ctx, unexpected, |_| {
            panic!("forwarded delegation")
        })
    };
    let mut action = bytes(34);
    let mut ctx = HandlerContext::default();
    assert_eq!(run(&mut gate, &action, &ctx), Err(Rejected(0x10a)));
    gate.accounts.staking.native_token_exists = true;
    assert_eq!(run(&mut gate, &action, &ctx), Err(Rejected(0x33)));
    put(&mut action, 40, 7);
    action[56..76].copy_from_slice(&OTHER);
    action[76] = 1;
    assert_eq!(run(&mut gate, &action[..77], &ctx), Err(Truncated));
    assert_eq!(run(&mut gate, &action, &ctx), Err(MissingTime));
    ctx.now = action_dispatch::set_referrer::Moment::new(719_165, 86_399, 15);
    ctx.mode_b9a = 2;
    assert_eq!(run(&mut gate, &action, &ctx), Err(Rejected(0x95)));
    let staking = &mut gate.accounts.staking;
    staking.current_epoch = Some(42);
    staking.active_stakes.insert(
        OTHER,
        ActiveValidatorStake {
            epoch_min_stake: 100,
            current_stake: 100,
        },
    );
    staking.validators.insert(
        OTHER,
        ValidatorDelegationInfo {
            profile_disabled: false,
            delegations_disabled: false,
            registered_at: JailingTime::new(719_163, 0, 0),
        },
    );
    staking.user_balances.insert(USER, 10);
    staking.pending_withdrawals.insert(USER, 4);
    assert_eq!(run(&mut gate, &action, &ctx), Err(Rejected(0x10b)));
    put(&mut action, 40, 6);
    assert_eq!(
        run(&mut gate, &action, &ctx),
        Ok(HandlerResult::<()>::Success)
    );
    let staking = &gate.accounts.staking;
    assert_eq!(staking.user_balances[&USER], 4);
    assert!(!staking.user_balances.contains_key(&ALIAS));
    let until = JailingTime::new(719_166, 119, 15);
    assert_eq!(staking.user_delegations[&USER][&OTHER].locked_until, until);
    assert_eq!(staking.active_stakes[&OTHER].current_stake, 106);
    action[77] = 1;
    assert_eq!(
        run(&mut gate, &action, &ctx),
        Err(Delegation(DelegationError::LockupActive {
            locked_until: until
        }))
    );
    action[77] = 2;
    assert_eq!(run(&mut gate, &action, &ctx), Ok(HandlerResult::Success));
    assert_eq!(gate.accounts.staking.user_balances[&USER], 10);
    assert_eq!(
        gate.accounts.staking.active_stakes[&OTHER].current_stake,
        100
    );
}

#[test]
fn weight_debits_the_original_and_credits_the_requested_user() {
    use node115_quantity_source::{Account, Context};
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &SelectorState::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let run = |g: &mut Admission<'_>, raw: &[u8]| {
        g.handle(
            ActionView::inline(raw),
            USER,
            &HandlerContext::default(),
            unexpected,
            |call| {
                assert_eq!((call.original, call.effective), (USER, ALIAS));
                let HandlerArgs::DistributeWeightFee { fee } = call.arguments else {
                    panic!("incorrect fee sink")
                };
                fee
            },
        )
    };
    let mut action = bytes(66);
    put(&mut action, 8, LIMIT - 1);
    assert_eq!(run(&mut gate, &action), Err(Rejected(0x36)));
    gate.state.users.insert(USER, None);
    assert_eq!(run(&mut gate, &action), Err(Rejected(0x154)));
    let past = (LIMIT - 1) / 500 + 1;
    put(&mut action, 8, past);
    assert_eq!(run(&mut gate, &action), Err(Overflow(500 * past)));
    put(&mut action, 8, 2);
    assert_eq!(run(&mut gate, &action), Err(MissingDexRoot));
    gate.accounts.weight_ledger = Some(Context {
        accounts: BTreeMap::from([(
            USER,
            Account {
                base: 1_500,
                positions: vec![],
            },
        )]),
        reserves: BTreeMap::from([(USER, 501)]),
        oracles: vec![],
        cap: 4,
    });
    assert_eq!(run(&mut gate, &action), Err(Rejected(0x35)));
    assert!(gate.accounts.request_weights.is_empty());
    let ledger = gate.accounts.weight_ledger.as_mut().unwrap();
    assert_eq!(ledger.accounts[&USER].base, 1500);
    ledger.reserves.insert(USER, 500);
    action[16] = 3;
    action[17..37].copy_from_slice(&OTHER);
    assert_eq!(run(&mut gate, &action[..36]), Err(Truncated));
    assert_eq!(run(&mut gate, &action), Err(Rejected(0x36)));
    gate.state.users.insert(OTHER, None);
    gate.accounts.request_weights.insert(OTHER, u64::MAX - 1);
    assert_eq!(run(&mut gate, &action), Ok(HandlerResult::Forwarded(1000)));
    assert_eq!(
        gate.accounts.request_weights,
        BTreeMap::from([(OTHER, u64::MAX)])
    );
    assert_eq!(run(&mut gate, &action), Err(Rejected(0x35)));
    let ledger = gate.accounts.weight_ledger.as_mut().unwrap();
    assert_eq!(ledger.accounts[&USER].base, 500);
    ledger.reserves.clear();
    action[16] = 0;
    put(&mut action, 8, 1);
    assert_eq!(
        run(&mut gate, &action[..17]),
        Ok(HandlerResult::Forwarded(500))
    );
    assert_eq!(gate.accounts.request_weights[&USER], 1);
    assert_eq!(
        gate.accounts.weight_ledger.as_ref().unwrap().accounts[&USER].base,
        0
    );
}

#[test]
fn withdrawal_requires_active_stake_before_applying_the_queue_cap() {
    use node115_staking::{JailingTime, QueuedWithdrawal, UserDelegation, WithdrawalQueueError};
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &SelectorState::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let apply = |gate: &mut Admission<'_>, context: &HandlerContext, amount| {
        let mut action = bytes(61);
        put(&mut action, 40, amount);
        gate.handle(
            ActionView::inline(&action),
            USER,
            context,
            unexpected,
            |_| panic!("forwarded withdrawal"),
        )
    };
    let now = JailingTime::new(719_165, 1, 99);
    let mut ctx = HandlerContext {
        now: action_dispatch::set_referrer::Moment::new(now.major, now.seconds, now.nanos),
        ..Default::default()
    };
    assert_eq!(apply(&mut gate, &ctx, 0), Err(Rejected(0x10a)));
    gate.accounts.staking.native_token_exists = true;
    assert_eq!(apply(&mut gate, &ctx, 0), Err(Rejected(0x31)));
    assert_eq!(apply(&mut gate, &ctx, 1), Err(MissingStakeCounts(USER)));
    let until = JailingTime::new(719_165, 1, 100);
    gate.accounts.staking_locks.insert(USER, until);
    ctx.stake_counts.insert(USER, [u64::MAX, 0, 0, 0]);
    assert_eq!(apply(&mut gate, &ctx, 1), Err(Rejected(0xc5)));
    ctx.stake_counts.insert(USER, [1, 0, 0, 0]);
    assert_eq!(
        apply(&mut gate, &ctx, 50),
        Err(Withdrawal(WithdrawalQueueError::LongTermStakingLocked {
            until
        }))
    );
    gate.accounts.staking_locks.insert(USER, now);
    gate.accounts.staking.user_balances.insert(USER, 1000);
    gate.accounts.staking.user_delegations.insert(
        USER,
        BTreeMap::from([(
            OTHER,
            UserDelegation {
                amount: 99_050,
                locked_until: until,
            },
        )]),
    );
    assert_eq!(apply(&mut gate, &ctx, 51), Err(Rejected(0x142)));
    assert!(!gate.accounts.staking_locks.contains_key(&USER));
    assert_eq!(apply(&mut gate, &ctx, 50), Ok(HandlerResult::<()>::Success));
    assert_eq!(gate.accounts.staking.pending_withdrawals[&USER], 50);
    assert_eq!(gate.accounts.staking.available_to_delegate(&USER), 950);
    assert_eq!(
        gate.accounts.withdrawals[&JailingTime::new(719_172, 1, 99)],
        [QueuedWithdrawal {
            user: USER,
            wei: 50
        }]
    );
    assert_eq!(apply(&mut gate, &ctx, 1), Err(Rejected(0x142)));
    ctx.stake_counts.insert(USER, [0; 4]);
    // Total active stake is sufficient. The queue still checks liquid funds.
    assert_eq!(apply(&mut gate, &ctx, 951), Err(Rejected(0x142)));
    for _ in 0..4 {
        assert_eq!(apply(&mut gate, &ctx, 1), Ok(HandlerResult::Success));
    }
    assert_eq!(
        apply(&mut gate, &ctx, 1),
        Err(Withdrawal(
            WithdrawalQueueError::TooManyConcurrentWithdrawals { pending_count: 5 }
        ))
    );
    let queue = gate.accounts.withdrawals.clone();
    // Two valid products overflow the sum. The saturating fold then fails
    // the checked addition in the outer queue function before the count cap.
    ctx.stake_counts.insert(USER, [u64::MAX / 100_000, 1, 0, 0]);
    assert_eq!(apply(&mut gate, &ctx, 1), Err(Rejected(0x142)));
    assert_eq!(gate.accounts.withdrawals, queue);
    assert_eq!(gate.accounts.staking.pending_withdrawals[&USER], 54);
    assert!(!gate.accounts.pending_counts.contains_key(&ALIAS));
}

#[test]
fn withdrawal_reports_each_carry_only_after_the_last_product_succeeds() {
    // #115 0x2c69863..0x2c69922. Local-chain rows at 0x457d00,
    // 0x457b00, 0x457f00 and 0x457d00. Every pair of maxima carries.
    thread_local! {
        static REPORTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::new()),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &SelectorState::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    gate.accounts.staking.native_token_exists = true;
    let mut action = bytes(61);
    put(&mut action, 40, 1);
    let mut ctx = HandlerContext {
        now: action_dispatch::set_referrer::Moment::new(719_165, 1, 99),
        report_stake_sum_overflow: Some(|| REPORTS.set(REPORTS.get() + 1)),
        ..Default::default()
    };
    let a = u64::MAX / 100_000;
    let b = u64::MAX / 50_000;
    let c = u64::MAX / 200_000;
    for (counts, error, reports) in [
        ([a, b, c, a + 1], 0xc5, 0),
        ([a, b, c, a], 0x142, 3),
        ([a, b, 0, a], 0x142, 2),
        ([a, b, 0, 0], 0x142, 1),
        ([a, 0, 0, 0], 0x142, 0),
    ] {
        ctx.stake_counts.insert(USER, counts);
        let result = gate.handle(ActionView::inline(&action), USER, &ctx, unexpected, |_| ());
        assert_eq!(result, Err(Rejected(error)), "{counts:?}");
        assert_eq!(REPORTS.replace(0), reports, "{counts:?}");
        assert!(gate.accounts.withdrawals.is_empty());
    }
}

#[test]
fn both_digest_votes_bind_the_original_sender_before_the_height_guard() {
    use action_dispatch::digest_vote::vote_digest;
    let rows =
        include_str!("../../../research/work-items/RE-012-node115-gossip-vote-hash/vectors.tsv");
    let mut checked = 0;
    for row in rows.lines().skip(1) {
        let cols: Vec<_> = row.split('\t').collect();
        let height = cols[0].parse::<u64>().unwrap();
        let word = |text: &str| -> [u8; 32] {
            std::array::from_fn(|i| hex(&text[2 * i..2 * i + 2]) as u8)
        };
        let digest = word(cols[1]);
        assert_eq!(vote_digest(height, &digest), word(cols[3]));
        assert_ne!(vote_digest(height, &digest), word(cols[5]));
        let original = address(cols[4]);
        let mut gate = Admission {
            overrides: Overrides::Tree(&BTreeMap::from([(original, ALIAS)])),
            aliases: empty_table(),
            restricted: &BTreeSet::new(),
            selector: &SelectorState::default(),
            state: &mut state(),
            accounts: &mut Default::default(),
        };
        for i in [86, 87] {
            let mut action = bytes(i);
            action[8..40].copy_from_slice(&digest);
            put(&mut action, 40, height);
            // Public recovery fixture, both compact scalars represented little endian.
            action[48] = 1;
            action[80] = 1;
            let mut run = |data: &[u8], caller| -> Result<HandlerResult<()>, _> {
                gate.handle(
                    ActionView::inline(data),
                    caller,
                    &HandlerContext::default(),
                    unexpected,
                    |_| panic!("digest votes have a local result"),
                )
            };
            assert_eq!(run(&action[..112], original), Err(Truncated));
            assert_eq!(run(&action, address(cols[6])), Err(Rejected(0x12e)));
            assert_eq!(run(&action, ALIAS), Err(Rejected(0x12e)));
            let expected = if height >= LIMIT {
                Err(Overflow(height))
            } else {
                Err(Rejected(0x95))
            };
            for v in [0, 27, 35] {
                action[112] = v;
                assert_eq!(run(&action[..113], original), expected);
            }
            action[8] ^= 1;
            assert_eq!(run(&action, original), Err(Rejected(0x12e)));
            action[112] = 2;
            assert_eq!(run(&action, original), Err(Rejected(0x7e)));
            action[48..113].fill(0);
            assert_eq!(run(&action, original), Err(Rejected(0x7e)));
            checked += 1;
        }
    }
    assert_eq!(checked, 26);
}

#[test]
fn schedule_cancel_uses_the_original_volume_and_preserves_trigger_counts() {
    use action_dispatch::schedule_cancel::{collect_due, Moment, Volume};
    use action_dispatch::set_referrer::Moment as ExchangeTime;

    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::from([USER, ALIAS]),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut context = HandlerContext {
        now: ExchangeTime::new(719_163, 0, 1_000_000),
        ..Default::default()
    };
    let run = |gate: &mut Admission<'_>, context: &HandlerContext, flag, deadline| {
        let mut d = bytes(18);
        put(&mut d, 8, flag);
        put(&mut d, 16, deadline);
        gate.handle(ActionView::inline(&d), USER, context, unexpected, |_| {
            panic!("the schedule request is handled locally")
        })
    };
    let volume = |scaled| Volume {
        scaled,
        raw: u64::MAX,
    };
    context.cancel_volumes.perpetual.push(BTreeMap::from([
        (USER, volume(99_999_999)),
        (ALIAS, volume(u64::MAX)),
    ]));
    let low_volume = Err(ScheduleCancelVolume {
        reported_bits: 999_999.99_f64.to_bits(),
    });
    for line in include_str!(
        "../../../research/work-items/RE-010-node115-dispatch-admission/schedule-volume/bits.txt"
    )
    .lines()
    {
        let (scaled, bits) = line.split_once(' ').unwrap();
        context.cancel_volumes.perpetual[0].insert(USER, volume(scaled.parse().unwrap()));
        let expected = Err(ScheduleCancelVolume {
            reported_bits: bits.parse().unwrap(),
        });
        assert_eq!(run(&mut gate, &context, 1, 5002), expected);
        assert_eq!(run(&mut gate, &context, 0, 0), expected);
        assert!(gate.accounts.scheduled_cancels.entries.is_empty());
    }
    context.cancel_volumes.perpetual[0].insert(USER, volume(99_999_999));
    assert_eq!(run(&mut gate, &context, 1, LIMIT), Err(Overflow(1)));
    assert_eq!(run(&mut gate, &context, 1, LIMIT - 1), low_volume);
    assert_eq!(run(&mut gate, &context, 0, u64::MAX), low_volume);
    context.cancel_volumes.spot.insert(USER, volume(1));
    let ok = Ok(HandlerResult::Success);
    assert_eq!(run(&mut gate, &context, 0, u64::MAX), ok);
    assert_eq!(run(&mut gate, &context, 1, LIMIT - 1), Err(Rejected(0x89)));
    assert_eq!(run(&mut gate, &context, 1, 5001), Err(Rejected(0x11b)));
    assert!(gate.accounts.scheduled_cancels.entries.is_empty());

    assert_eq!(run(&mut gate, &context, 1, 5002), ok);
    let tracker = &mut gate.accounts.scheduled_cancels;
    assert_eq!(tracker.entries.len(), 1);
    assert_eq!(
        tracker.entries[&USER].deadline,
        Moment::from_unix_millis(5002)
    );
    tracker.entries.get_mut(&USER).unwrap().fired_count = 9;
    assert_eq!(run(&mut gate, &context, 1, 7000), ok);
    context.cancel_volumes.spot.clear();
    assert_eq!(run(&mut gate, &context, 0, 0), low_volume);
    assert_eq!(
        gate.accounts.scheduled_cancels.entries[&USER].deadline,
        Moment::from_unix_millis(7000)
    );
    context.cancel_volumes.spot.insert(USER, volume(1));
    assert_eq!(run(&mut gate, &context, 0, u64::MAX), ok);
    let entry = gate.accounts.scheduled_cancels.entries[&USER];
    assert_eq!((entry.fired_count, entry.deadline), (9, None));
    assert_eq!(run(&mut gate, &context, 1, 7000), ok);
    let due = collect_due(
        &mut gate.accounts.scheduled_cancels,
        Moment::from_unix_millis(7000).unwrap(),
    );
    assert_eq!(due, BTreeSet::from([USER]));
    context.now = ExchangeTime::new(719_163, 7, 0);
    assert_eq!(run(&mut gate, &context, 1, 12000), Err(Rejected(0x11b)));
    assert_eq!(run(&mut gate, &context, 1, 12001), Err(Rejected(0x11c)));
    let entry = gate.accounts.scheduled_cancels.entries[&USER];
    assert_eq!((entry.fired_count, entry.deadline), (10, None));
}

#[test]
fn gov_vote_shares_the_original_delegations_and_staking_locks() {
    use action_dispatch::governance::Proposal;
    use action_dispatch::set_referrer::Moment;
    use node115_staking::{JailingTime, RecordedVote, UserDelegation};

    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut context = HandlerContext {
        mode_b9a: 3,
        ..Default::default()
    };
    let mut d = bytes(50);
    let key = std::array::from_fn(|i| i as u8 + 1);
    d[0x28..0x48].copy_from_slice(&key);
    d[0x51] = 0xa5;
    let vote = |gate: &mut Admission<'_>, ctx: &HandlerContext, data: &[u8]| {
        gate.handle(ActionView::inline(data), USER, ctx, unexpected, |_| {
            panic!("governance votes are applied locally")
        })
    };
    assert_eq!(vote(&mut gate, &context, &d[..8]), Err(Rejected(0x91)));
    context.mode_b9a = 2;
    assert_eq!(vote(&mut gate, &context, &d[..0x51]), Err(Truncated));
    assert_eq!(vote(&mut gate, &context, &d), Err(MissingTime));
    context.now = Moment::new(719_163, 9, 11);
    assert_eq!(vote(&mut gate, &context, &d), Err(Rejected(0x114)));

    let end = JailingTime::new(719_163, 9, 11);
    let later = JailingTime::new(719_163, 9, 12);
    let earlier = JailingTime::new(719_162, 86399, 999_999_999);
    let proposal = Proposal {
        threshold: 0,
        kind: node115_staking::ProposalKind::Kind0,
        proposer: OTHER,
        title: "test".into(),
        description: "test".into(),
        end_time: end,
        votes: BTreeMap::new(),
    };
    gate.accounts.proposals.insert(key, proposal.clone());
    let row = |amount, locked_until| UserDelegation {
        amount,
        locked_until,
    };
    gate.accounts
        .staking
        .user_delegations
        .insert(ALIAS, BTreeMap::from([(OTHER, row(99, earlier))]));
    gate.accounts.staking_locks.insert(USER, later);
    assert_eq!(vote(&mut gate, &context, &d), Err(Rejected(0x116)));
    gate.accounts.staking.user_delegations.insert(
        USER,
        BTreeMap::from([(ALIAS, row(u64::MAX, earlier)), (OTHER, row(2, later))]),
    );
    assert_eq!(vote(&mut gate, &context, &d), Err(Rejected(0x116)));
    assert_eq!(gate.accounts.proposals[&key], proposal);
    let rows = gate
        .accounts
        .staking
        .user_delegations
        .get_mut(&USER)
        .unwrap();
    assert_eq!(rows[&ALIAS].locked_until, earlier);
    rows.get_mut(&ALIAS).unwrap().amount = 3;
    let ok = Ok(HandlerResult::<()>::Success);
    assert_eq!(vote(&mut gate, &context, &d[..0x52]), ok);
    assert_eq!(
        gate.accounts.proposals[&key].votes,
        BTreeMap::from([(
            USER,
            RecordedVote {
                weight: 20,
                choice: 0xa5
            }
        )])
    );
    let rows = &gate.accounts.staking.user_delegations;
    assert_eq!(rows[&USER][&ALIAS].locked_until, end);
    assert_eq!(rows[&USER][&OTHER].locked_until, later);
    assert_eq!(rows[&ALIAS][&OTHER].locked_until, earlier);
    assert_eq!(gate.accounts.staking_locks[&USER], later);
    assert_eq!(vote(&mut gate, &context, &d), Err(Rejected(0x115)));
    context.now = Moment::new(719_163, 9, 12);
    assert_eq!(vote(&mut gate, &context, &d), Err(Rejected(0x117)));
    assert_eq!(gate.accounts.staking_locks[&USER], later);

    d[0x47] ^= 1;
    let mut next = key;
    next[31] ^= 1;
    gate.accounts.proposals.insert(
        next,
        Proposal {
            end_time: later,
            ..proposal
        },
    );
    assert_eq!(vote(&mut gate, &context, &d), ok);
    assert_eq!(gate.accounts.proposals[&next].votes[&USER].weight, 5);
    assert!(!gate.accounts.staking_locks.contains_key(&USER));
}

#[test]
fn proposal_gates_supply_identifier_threshold_and_vote_share_one_state() {
    use action_dispatch::{governance::ProposalSupply, set_referrer::Moment};
    use node115_staking::{JailingTime, UserDelegation};

    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut context = HandlerContext {
        now: Moment::new(719_163, 86399, 123),
        mode_b9a: 3,
        event_words: Some([1, 3]),
        ..Default::default()
    };
    let propose =
        |gate: &mut Admission<'_>, ctx: &HandlerContext, title: &str, desc: &str, window: u8| {
            let mut d = bytes(49);
            put(&mut d, 0x18, title.len() as u64);
            put(&mut d, 0x30, desc.len() as u64);
            d[0x61] = window;
            let action = ActionView {
                strings: &[(8, title.as_bytes()), (0x20, desc.as_bytes())],
                ..ActionView::inline(&d[..0x62])
            };
            gate.handle(action, USER, ctx, unexpected, |_| {
                panic!("proposal must be handled locally")
            })
        };
    let create = |gate: &mut Admission<'_>, ctx: &HandlerContext| propose(gate, ctx, "a", "b", 1);
    assert_eq!(create(&mut gate, &context), Err(Rejected(0x91)));
    context.mode_b9a = 2;
    assert_eq!(create(&mut gate, &context), Err(Rejected(0x10a)));
    gate.accounts.staking.native_token_exists = true;
    assert_eq!(create(&mut gate, &context), Err(MissingProposalSupply));
    let supply = ProposalSupply {
        token: 1,
        issued: 10_000,
        removed: 25,
        excluded: vec![(ALIAS, 20)],
        staking_deduction: 5,
    };
    let mut input = supply.clone();
    input.issued = u64::MAX - 40_000_000_000_000 + 1;
    context.proposal_supply = Some(input);
    assert_eq!(
        propose(&mut gate, &context, &"a".repeat(101), "", 0),
        Err(Rejected(0xc3))
    );
    let early = JailingTime::new(719_163, 0, 0);
    let row = |amount| UserDelegation {
        amount,
        locked_until: early,
    };
    gate.accounts.staking.user_balances.insert(ALIAS, 30);
    gate.accounts.staking.pending_withdrawals.insert(ALIAS, 10);
    gate.accounts.pending_counts.insert(ALIAS, 99);
    gate.accounts
        .staking
        .user_delegations
        .insert(ALIAS, BTreeMap::from([(OTHER, row(120))]));
    context.proposal_supply = Some(ProposalSupply {
        excluded: vec![(ALIAS, u64::MAX - 119)],
        ..supply.clone()
    });
    assert_eq!(create(&mut gate, &context), Err(Rejected(0xc3)));
    context.proposal_supply = Some(supply);
    assert_eq!(
        propose(&mut gate, &context, &"a".repeat(101), "", 0),
        Err(Rejected(0x158))
    );
    assert_eq!(
        propose(&mut gate, &context, "", &"b".repeat(1001), 0),
        Err(Rejected(0x158))
    );
    assert_eq!(
        propose(&mut gate, &context, &"é".repeat(50), "b", 0),
        Err(Rejected(0x10f))
    );
    assert_eq!(
        propose(&mut gate, &context, "a", "", 0),
        Err(Rejected(0x110))
    );
    assert_eq!(
        propose(&mut gate, &context, "a", "b", 4),
        Err(InvalidProposalWindow(4))
    );
    gate.accounts
        .staking
        .user_delegations
        .insert(USER, BTreeMap::from([(OTHER, row(999_999_999))]));
    assert_eq!(create(&mut gate, &context), Err(Rejected(0x111)));
    assert!(gate.accounts.proposals.is_empty());
    gate.accounts
        .staking
        .user_delegations
        .get_mut(&USER)
        .unwrap()
        .insert(ALIAS, row(1));

    // RE-005 event-context oracle, mode 2, words 1,3,0.
    let raw = "489c8a9cebfada630e2101010103007d05c192a32e495ad8e2c9f52f4984aa70";
    let id = std::array::from_fn(|i| hex(&raw[2 * i..2 * i + 2]) as u8);
    let made = |id| Ok(HandlerResult::<()>::ProposalCreated(id));
    assert_eq!(
        propose(&mut gate, &context, &"é".repeat(25), &"b".repeat(1000), 1),
        made(id)
    );
    let p = &gate.accounts.proposals[&id];
    assert_eq!(
        (p.title.len(), p.description.len(), p.proposer),
        (50, 1000, USER)
    );
    assert_eq!(p.end_time, JailingTime::new(719_164, 299, 123));
    assert_eq!(p.kind, node115_staking::ProposalKind::Kind1);
    // (10_000 - 25 - (20 + 120 + 20 + 10) - 5) * 0.10
    assert_eq!(p.threshold, 980);
    assert_eq!(create(&mut gate, &context), Err(Rejected(0x112)));
    let mut vote = bytes(50);
    vote[0x28..0x48].copy_from_slice(&id);
    vote[0x51] = 1;
    assert_eq!(
        gate.handle(
            ActionView::inline(&vote),
            USER,
            &context,
            unexpected,
            |_| panic!()
        ),
        Ok(HandlerResult::<()>::Success)
    );
    assert_eq!(
        gate.accounts.proposals[&id].votes[&USER].weight,
        1_000_000_000
    );

    context.event_words = None;
    context.proposal_supply = Some(ProposalSupply {
        issued: u64::MAX,
        ..Default::default()
    });
    assert_eq!(propose(&mut gate, &context, "a", "b", 0), made([0; 32]));
    let p = &gate.accounts.proposals[&[0; 32]];
    assert_eq!(p.end_time, JailingTime::new(719_164, 119, 123));
    assert_eq!(p.threshold, 922_337_203_685_477_632);
    context.event_words = Some([0, 3]);
    context.mode_b9a = 0;
    context.now = Moment::new(95_745_399, 0, 0);
    context.proposal_supply = Some(ProposalSupply {
        issued: 1,
        removed: 2,
        ..Default::default()
    });
    let Ok(HandlerResult::ProposalCreated(third)) = create(&mut gate, &context) else {
        panic!()
    };
    let p = &gate.accounts.proposals[&third];
    assert_eq!(
        p.end_time,
        JailingTime::new(95_745_399, 86_399, 999_999_999)
    );
    assert_eq!(p.threshold, 0);
    assert_eq!(create(&mut gate, &context), Err(Rejected(0x112)));
    context.event_words = Some([1, 3]);
    assert_eq!(create(&mut gate, &context), Err(Rejected(0x113)));
    assert_eq!(gate.accounts.proposals.len(), 3);
}

#[test]
fn disabling_a_linked_trader_persists_for_both_admission_keys() {
    use node115_staking::link_staking_state::Link;
    let ctx = HandlerContext::default();
    let overrides = BTreeMap::from([(USER, ALIAS), ([4; 20], OTHER)]);
    let mut gate = Admission {
        overrides: Overrides::Tree(&overrides),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let run = |gate: &mut Admission<'_>, sender, data: &[u8]| {
        gate.handle(ActionView::inline(data), sender, &ctx, unexpected, |_| {
            panic!("local handler forwarded")
        })
    };
    let ok = Ok(HandlerResult::<()>::Success);
    let mut disable = bytes(85);
    disable[0x2f] = 0xff;
    disable[0x30..0x44].copy_from_slice(&OTHER);
    disable[0x44] = 0xff;
    assert_eq!(run(&mut gate, USER, &disable[..0x43]), Err(Truncated));
    assert_eq!(run(&mut gate, USER, &disable), Err(TradingUserNotLinked));

    gate.accounts.staking.user_balances.insert(USER, 0);
    let mut link = bytes(11);
    link[0x30..0x44].copy_from_slice(&USER);
    assert_eq!(run(&mut gate, OTHER, &link), ok);
    assert_eq!(run(&mut gate, USER, &disable), Err(TradingUserNotLinked));
    link[0x30..0x44].copy_from_slice(&OTHER);
    link[0x45] = 1;
    assert_eq!(run(&mut gate, USER, &link), ok);
    assert_eq!(run(&mut gate, ALIAS, &disable), Err(TradingUserNotLinked));
    assert_eq!(
        gate.disable_trading_user(OTHER, USER),
        Err(TradingUserNotLinked)
    );
    assert!(gate.accounts.added_restrictions.is_empty());
    let before = gate.accounts.staking_links.clone();
    assert_eq!(run(&mut gate, USER, &disable[..0x44]), ok);
    assert_eq!(run(&mut gate, USER, &disable), ok);
    assert_eq!(gate.accounts.staking_links, before);
    assert_eq!(before[&OTHER], Link { tag: 1, peer: USER });
    assert_eq!(gate.accounts.added_restrictions, BTreeSet::from([OTHER]));
    assert_eq!(run(&mut gate, USER, &bytes(0)), ok);
    for actor in [OTHER, [4; 20]] {
        assert_eq!(run(&mut gate, actor, &bytes(0)), Err(Rejected(0x120)));
        assert_eq!(run(&mut gate, actor, &disable[..8]), Err(Rejected(0x120)));
        // Cancellation takes the reducing exception to both prior-key checks.
        assert!(gate
            .admit(&ActionView::inline(&bytes(3)), actor, unexpected)
            .is_ok());
    }
}

#[test]
fn disabled_trader_matches_interpreted_tree_and_ring_cases() {
    use node115_staking::link_staking_state::Link;
    let cases =
        include_str!("../../../research/work-items/RE-010-node115-disable-trader/cases.tsv");
    let caller: Address = std::array::from_fn(|i| 10 + i as u8);
    let trading: Address = std::array::from_fn(|i| 100 + i as u8);
    let low = [3; 20];
    let high = [211; 20];
    let mut action = bytes(85);
    action[0x30..0x44].copy_from_slice(&trading);
    let ctx = HandlerContext::default();
    assert_eq!(cases.lines().count(), 301);
    for row in cases.lines() {
        let values: Vec<i32> = row.split_whitespace().map(|s| s.parse().unwrap()).collect();
        let [tag, differing, shape, reply, restricted, count] = values[..] else {
            panic!("{row}")
        };
        let initial = match shape {
            0 => BTreeSet::new(),
            1 => BTreeSet::from([trading]),
            2 => BTreeSet::from([low]),
            3 => BTreeSet::from([high]),
            4 => BTreeSet::from([low, high]),
            _ => panic!("{row}"),
        };
        let mut gate = Admission {
            overrides: Overrides::Tree(&BTreeMap::from([(caller, [55; 20])])),
            aliases: empty_table(),
            restricted: &initial,
            selector: &Default::default(),
            state: &mut state(),
            accounts: &mut Default::default(),
        };
        gate.accounts.staking_links.insert(
            low,
            Link {
                tag: 2,
                peer: caller,
            },
        );
        gate.accounts.staking_links.insert(
            high,
            Link {
                tag: 1,
                peer: caller,
            },
        );
        if tag >= 0 {
            let mut peer = caller;
            if differing >= 0 {
                peer[differing as usize] ^= 1;
            }
            gate.accounts.staking_links.insert(
                trading,
                Link {
                    tag: tag.try_into().unwrap(),
                    peer,
                },
            );
        }
        let before = gate.accounts.staking_links.clone();
        let result = gate.handle(
            ActionView::inline(&action),
            caller,
            &ctx,
            unexpected,
            |_| panic!("forwarded"),
        );
        match reply {
            14 => assert_eq!(result, Ok(HandlerResult::<()>::Success), "{row}"),
            15 => assert_eq!(result, Err(TradingUserNotLinked), "{row}"),
            _ => panic!("{row}"),
        }
        assert_eq!(gate.accounts.staking_links, before, "{row}");
        assert_eq!(gate.is_restricted(&trading), restricted == 1, "{row}");
        assert_eq!(
            initial.len() + gate.accounts.added_restrictions.len(),
            count as usize,
            "{row}"
        );
    }
}

#[test]
fn staking_user_modify_creates_the_balance_key_used_by_link_requests() {
    use action_dispatch::set_referrer::Moment;
    use node115_staking::{
        link_staking_state::{Error, Link},
        JailingTime,
    };
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS), (OTHER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut context = HandlerContext::default();
    let run = |gate: &mut Admission<'_>, ctx: &HandlerContext, user, data: &[u8]| {
        gate.handle(ActionView::inline(data), user, ctx, unexpected, |_| {
            panic!("expected local state change")
        })
    };
    let ok = Ok(HandlerResult::<()>::Success);
    let mut req = bytes(11);
    req[0x30..0x44].copy_from_slice(&USER);
    req[0x44] = 0xff;
    let mut confirm = req;
    confirm[0x30..0x44].copy_from_slice(&OTHER);
    confirm[0x45] = 0xff;
    let missing = Err(LinkStaking(Error::NoStakedKey));
    assert_eq!(
        run(&mut gate, &context, OTHER, &req[..0x45]),
        Err(Truncated)
    );
    assert_eq!(run(&mut gate, &context, OTHER, &req), missing);
    assert_eq!(run(&mut gate, &context, USER, &req), missing);
    assert_eq!(
        run(&mut gate, &context, USER, &confirm),
        Err(LinkStaking(Error::PendingRequestRequired))
    );
    let mut modify = bytes(63);
    modify[0x30] = 0xff;
    assert_eq!(
        run(&mut gate, &context, USER, &modify[..0x31]),
        Err(Truncated)
    );
    assert_eq!(run(&mut gate, &context, USER, &modify), ok);
    assert!(gate.accounts.staking.user_balances.is_empty());
    modify[0x31] = 2;
    assert_eq!(run(&mut gate, &context, USER, &modify), Err(MissingTime));
    context.mode_b9a = 3;
    assert_eq!(
        run(&mut gate, &context, USER, &modify[..8]),
        Err(Rejected(0x91))
    );
    context.mode_b9a = 0;
    context.now = Moment::new(719_163, 86_399, 7);
    assert_eq!(run(&mut gate, &context, USER, &modify[..0x32]), ok);
    assert_eq!(
        gate.accounts.staking.user_balances,
        BTreeMap::from([(USER, 0)])
    );
    assert_eq!(
        gate.accounts.staking_locks[&USER],
        JailingTime::new(719_529, 21_599, 7)
    );
    assert_eq!(
        run(&mut gate, &context, USER, &req),
        Err(LinkStaking(Error::SameKey))
    );
    assert_eq!(run(&mut gate, &context, OTHER, &req), ok);
    assert_eq!(
        gate.accounts.staking_links,
        BTreeMap::from([(OTHER, Link { tag: 0, peer: USER })])
    );
    assert_eq!(
        run(&mut gate, &context, ALIAS, &confirm),
        Err(LinkStaking(Error::PendingRequestRequired))
    );
    gate.accounts.staking.user_balances.insert(USER, 73);
    for mode in [1, 2] {
        context.mode_b9a = mode;
        assert_eq!(run(&mut gate, &context, USER, &modify), ok);
        assert_eq!(
            gate.accounts.staking_locks[&USER],
            JailingTime::new(719_164, 299, 7)
        );
        assert_eq!(gate.accounts.staking.user_balances[&USER], 73);
    }
    context.now = Moment::new(95_745_399, 86_399, 7);
    assert_eq!(run(&mut gate, &context, USER, &modify), ok);
    assert_eq!(
        gate.accounts.staking_locks[&USER],
        JailingTime::new(95_745_399, 86_399, 999_999_999)
    );
    modify[0x31] = 0;
    assert_eq!(run(&mut gate, &context, USER, &modify), ok);
    assert!(gate.accounts.staking_locks.contains_key(&USER));
    gate.accounts.staking.user_balances.remove(&USER);
    assert_eq!(run(&mut gate, &context, USER, &confirm[..0x46]), ok);
    assert_eq!(
        gate.accounts.staking_links,
        BTreeMap::from([
            (
                USER,
                Link {
                    tag: 2,
                    peer: OTHER
                }
            ),
            (OTHER, Link { tag: 1, peer: USER })
        ])
    );
    gate.accounts.staking.user_balances.insert(USER, 1);
    assert_eq!(
        run(&mut gate, &context, OTHER, &req),
        Err(LinkStaking(Error::TradingAlreadyLinked))
    );
    assert_eq!(
        run(&mut gate, &context, ALIAS, &req),
        Err(LinkStaking(Error::StakingAlreadyLinked))
    );
}

#[test]
fn validator_handlers_keep_the_original_identity_and_limit_precedes_the_preimage() {
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut ctx = HandlerContext {
        mode_b9a: 2,
        ..Default::default()
    };
    let mut reg = [0u8; 0xcc];
    put(&mut reg, 0, 0x86 + 16);
    reg[0x48..0x68].fill(3);
    reg[0xcb] = 0xab;
    let apply = |gate: &mut Admission<'_>, ctx: &HandlerContext, bytes: &[u8]| {
        gate.handle(ActionView::inline(bytes), USER, ctx, unexpected, |call| {
            assert_eq!((call.original, call.effective), (USER, ALIAS));
            match call.arguments {
                HandlerArgs::RegisterValidator { mode, key, payload } => {
                    assert_eq!((mode, *key, payload[195]), (2, [3; 32], 0xab));
                }
                _ => panic!("expected validator operation"),
            }
            call.arm.index
        })
    };
    assert_eq!(apply(&mut gate, &ctx, &reg[..0xcb]), Err(Truncated));
    assert_eq!(apply(&mut gate, &ctx, &reg), Err(Rejected(0x98)));
    ctx.registration_keys.insert([3; 32]);
    assert_eq!(
        apply(&mut gate, &ctx, &reg),
        Ok(HandlerResult::Forwarded(16))
    );
    reg[0x67] ^= 1;
    assert_eq!(apply(&mut gate, &ctx, &reg), Err(Rejected(0x98)));
    let mut w = bytes(41);
    put(&mut w, 8, LIMIT);
    put(&mut w, 16, u64::MAX);
    w[0x18..0x60].fill(0);
    w[0x60..0x74].copy_from_slice(&OTHER);
    w[0x74..0x88].copy_from_slice(&ALIAS);
    assert_eq!(apply(&mut gate, &ctx, &w), Err(Overflow(LIMIT)));
    put(&mut w, 8, LIMIT - 1);
    assert_eq!(apply(&mut gate, &ctx, &w[..0x87]), Err(Truncated));
    assert_eq!(apply(&mut gate, &ctx, &w[..0x88]), Err(Rejected(0x7e)));
}

fn dispatch_signer(
    accounts: &mut action_dispatch::accounts::AccountState,
    ctx: &HandlerContext,
    original: Address,
    bytes: &[u8],
) -> Result<HandlerResult<()>, DispatchError> {
    Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts,
    }
    .handle(ActionView::inline(bytes), original, ctx, unexpected, |_| {
        panic!("signer escaped")
    })
}

#[test]
fn signer_manual_deadline_and_cooldown_keep_the_original_signer() {
    use action_dispatch::{accounts::AccountState, set_referrer::Moment};
    use node115_staking::JailingTime;
    let mut accounts = AccountState::default();
    let mut ctx = HandlerContext {
        signers: BTreeSet::from([(0, USER)]),
        now: Moment::new(719_163, 86_399, 7),
        ..Default::default()
    };
    let mut b = bytes(60);
    let call = |a: &mut AccountState, ctx: &HandlerContext, tag| {
        let mut data = bytes(60);
        data[8] = tag;
        dispatch_signer(a, ctx, USER, &data[..9])
    };
    let ok = Ok(HandlerResult::Success);
    assert_eq!(call(&mut accounts, &ctx, 0), ok);
    assert!(accounts.jailing.last_manual_unjail.is_empty());
    accounts.jailing.disabled_validators.insert(USER);
    assert_eq!(call(&mut accounts, &ctx, 0), Err(Rejected(0x99)));
    accounts.jailing.disabled_validators.clear();
    assert_eq!(call(&mut accounts, &ctx, 1), ok);
    assert_eq!(accounts.jailing.jailed_validators, BTreeSet::from([USER]));
    let until = JailingTime::new(719_163, 86_399, 8);
    accounts.jailing.jailed_until.insert(USER, until);
    assert_eq!(call(&mut accounts, &ctx, 0), Err(JailedUntil(until)));
    assert!(accounts.jailing.last_manual_unjail.is_empty());
    ctx.now = Moment::new(719_163, 86_399, 8);
    assert_eq!(call(&mut accounts, &ctx, 0), ok);
    assert_eq!(accounts.jailing.last_manual_unjail[&USER], until);
    assert_eq!(call(&mut accounts, &ctx, 1), ok);
    ctx.now = Moment::new(719_164, 299, 7);
    assert_eq!(call(&mut accounts, &ctx, 0), Err(Rejected(0x9f)));
    ctx.now = Moment::new(719_164, 299, 8);
    assert_eq!(call(&mut accounts, &ctx, 0), ok);
    accounts.jailing.exempt_validators.insert(USER);
    ctx.self_jail_blocked.insert(USER);
    assert_eq!(call(&mut accounts, &ctx, 1), ok);
    assert!(accounts.jailing.jailed_validators.is_empty());
    ctx.self_jail_blocked.clear();
    assert_eq!(call(&mut accounts, &ctx, 1), ok);
    assert!(accounts.jailing.jailed_validators.contains(&USER));
    assert_eq!(call(&mut accounts, &ctx, 0), ok);
    assert!(accounts.jailing.jailed_validators.is_empty());
    b[8] = 3;
    assert_eq!(
        dispatch_signer(&mut accounts, &ctx, USER, &b),
        Err(InvalidSignerAction(3))
    );
    assert_eq!(
        dispatch_signer(&mut accounts, &ctx, OTHER, &b),
        Err(Rejected(0x99))
    );
}

fn jail_vote(target: Address, seconds: u32) -> [u8; 44] {
    let mut b = [0; 44];
    put(&mut b, 0, 0xc2);
    b[8] = 2;
    b[9..29].copy_from_slice(&target);
    b[29..32].fill(0xff);
    // Native epoch date from #115 .rodata 0x5ff7b8.
    b[32..36].copy_from_slice(&0xf6401au32.to_le_bytes());
    b[36..40].copy_from_slice(&seconds.to_le_bytes());
    b[40..44].copy_from_slice(&7u32.to_le_bytes());
    b
}

#[test]
fn signer_peer_vote_crossing_drains_only_the_target_and_keeps_the_maximum() {
    use action_dispatch::accounts::AccountState;
    use node115_staking::JailingTime;
    let mut a = AccountState::default();
    let mut ctx = HandlerContext {
        signers: BTreeSet::from([(0, USER), (0, OTHER), (0, ALIAS)]),
        ..Default::default()
    };
    let target = [8; 20];
    let time = |s| JailingTime::new(719_163, s, 7);
    let submit = |a: &mut AccountState, ctx: &HandlerContext, who, seconds| {
        assert_eq!(
            dispatch_signer(a, ctx, who, &jail_vote(target, seconds)),
            Ok(HandlerResult::Success)
        );
    };
    a.jailing.active_validators.insert(target, 99);
    submit(&mut a, &ctx, USER, 10); // Snapshot absent.
    ctx.jail_weights = Some(BTreeMap::from([(USER, 4), (OTHER, 1), ([9; 20], 1)]));
    submit(&mut a, &ctx, ALIAS, 10); // No current weight entry.
    a.jailing.exempt_validators.insert(target);
    submit(&mut a, &ctx, USER, 10);
    assert!(a.jailing.jail_votes.is_empty());
    a.jailing.exempt_validators.clear();
    submit(&mut a, &ctx, USER, 10); // Exactly 2/3.
    submit(&mut a, &ctx, USER, 20); // Replace the old proposal.
    assert_eq!(
        a.jailing.jail_votes[&target],
        BTreeMap::from([(USER, time(20))])
    );
    assert!(a.jailing.jailed_validators.is_empty());
    a.jailing
        .jail_votes
        .insert(USER, BTreeMap::from([(OTHER, time(5))]));
    submit(&mut a, &ctx, OTHER, 30); // 5/6, one non-voter.
    assert_eq!(a.jailing.jailed_until[&target], time(20));
    assert_eq!(a.jailing.jailed_validators, BTreeSet::from([target]));
    assert_eq!(
        a.jailing.jail_votes.keys().copied().collect::<Vec<_>>(),
        [USER]
    );
    ctx.jail_weights = Some(BTreeMap::from([(USER, 4), (OTHER, 4), (ALIAS, 3)]));
    submit(&mut a, &ctx, USER, 10);
    submit(&mut a, &ctx, OTHER, 40); // Lower median cannot shorten an existing jail.
    assert_eq!(a.jailing.jailed_until[&target], time(20));
    submit(&mut a, &ctx, USER, 80);
    submit(&mut a, &ctx, OTHER, 50);
    assert_eq!(a.jailing.jailed_until[&target], time(50));
}

#[test]
fn signer_rejects_corrupt_views_and_checks_weights_on_both_sides_of_insertion() {
    use action_dispatch::accounts::AccountState;
    use node115_staking::JailingTime;
    let mut a = AccountState::default();
    let mut ctx = HandlerContext {
        signers: BTreeSet::from([(0, USER), (0, OTHER)]),
        jail_weights: Some(BTreeMap::from([(USER, u64::MAX), (OTHER, 1)])),
        ..Default::default()
    };
    a.jailing.active_validators.insert(ALIAS, 1);
    let b = jail_vote(ALIAS, 1);
    for end in [8, 9, 29, 32, 36, 40, 43] {
        assert_eq!(
            dispatch_signer(&mut a, &ctx, USER, &b[..end]),
            Err(Truncated)
        );
    }
    for (offset, value) in [
        (32, 0u32),
        (32, 0xf6401b),
        (36, 86_400),
        (40, 1_000_000_000),
    ] {
        let mut bad = b;
        bad[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert_eq!(
            dispatch_signer(&mut a, &ctx, USER, &bad),
            Err(InvalidJailTime)
        );
    }
    assert!(a.jailing.jail_votes.is_empty());
    let ok = Ok(HandlerResult::Success);
    assert_eq!(dispatch_signer(&mut a, &ctx, USER, &b), ok); // Total overflows.
    assert_eq!(dispatch_signer(&mut a, &ctx, OTHER, &b), ok); // Selected overflows too.
    assert_eq!(a.jailing.jail_votes[&ALIAS].len(), 2);
    ctx.jail_weights = Some(BTreeMap::from([(USER, u64::MAX)]));
    assert_eq!(dispatch_signer(&mut a, &ctx, USER, &b), ok); // Already quorate.
    assert!(a.jailing.jailed_validators.is_empty());
    a.jailing.jail_votes.get_mut(&ALIAS).unwrap().remove(&USER);
    let mut late = b;
    late[32..].copy_from_slice(&[
        0xde, 0xd6, 0xff, 0x7f, 0x7f, 0x51, 1, 0, 0xff, 0xc9, 0x9a, 0x3b,
    ]);
    assert_eq!(dispatch_signer(&mut a, &ctx, USER, &late), ok);
    assert_eq!(
        a.jailing.jailed_until[&ALIAS],
        JailingTime::new(95_745_399, 86_399, 999_999_999)
    );
    assert!(a.jailing.jail_votes.is_empty());
}

#[test]
fn bridge_withdrawal_authentication_and_epoch_lookup_precede_both_tracker_keys() {
    use action_dispatch::{accounts::AccountState, withdrawal_signing::Withdrawal};
    use bridge::BridgeRequestKey;
    use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};
    let rows = include_str!(
        "../../../research/work-items/RE-010-node115-withdrawal-signatures/vectors.tsv"
    );
    let ok = Ok(HandlerResult::Success);
    let mut count = 0;
    for row in rows.lines().skip(1) {
        let cells: Vec<_> = row.split('\t').collect();
        let mode = cells[0].parse::<u8>().unwrap();
        let user = std::array::from_fn(|i| i as u8);
        let key = BridgeRequestKey {
            address: user,
            word: cells[2].parse().unwrap(),
        };
        let request = Withdrawal {
            recipient: std::array::from_fn(|i| i as u8 + 20),
            amount: cells[1].parse().unwrap(),
        };
        let even = address(cells[8]);
        let odd = address(cells[9]);
        let digest: [u8; 32] = std::array::from_fn(|i| hex(&cells[7][2 * i..2 * i + 2]) as u8);
        let mut ctx = HandlerContext {
            mode_b9a: mode,
            snapshots: SnapshotStore::new((1 << 40) + 5),
            ..Default::default()
        };
        if mode < 2 {
            assert_eq!(request.digest(&key, &ctx), Err(MissingBridgeContract));
            ctx.local_bridge_contract = Some(address(cells[3]));
        } else {
            ctx.local_bridge_contract = Some([99; 20]);
        }
        assert_eq!(request.digest(&key, &ctx), Ok(digest));
        let mut a = AccountState::default();
        let mut data = bytes(41);
        put(&mut data, 8, request.amount);
        put(&mut data, 16, key.word);
        data[24] = 1;
        data[56] = 1;
        data[89..96].fill(0xa5);
        data[96..116].copy_from_slice(&user);
        data[116..136].copy_from_slice(&request.recipient);
        let run = |a: &mut AccountState, ctx: &HandlerContext, who: Address, b: &[u8; 160]| {
            Admission {
                overrides: Overrides::Tree(&BTreeMap::from([(even, ALIAS), (odd, ALIAS)])),
                aliases: empty_table(),
                restricted: &BTreeSet::new(),
                selector: &SelectorState::default(),
                state: &mut state(),
                accounts: a,
            }
            .handle(ActionView::inline(&b[..136]), who, ctx, unexpected, |_| {
                panic!("unexpected handoff")
            })
        };
        assert_eq!(run(&mut a, &ctx, ALIAS, &data), Err(Rejected(0x12e)));
        let mut corrupted = data;
        corrupted[88] = 2;
        assert_eq!(run(&mut a, &ctx, even, &corrupted), Err(Rejected(0x7e)));
        for offset in [8, 16, 115, 135] {
            corrupted = data;
            corrupted[offset] ^= 1;
            assert_eq!(run(&mut a, &ctx, even, &corrupted), Err(Rejected(0x12e)));
        }
        let entry = |id, signer, stake| ValidatorEntry {
            key: [id; 32],
            signer,
            hot_address: USER,
            stake,
        };
        ctx.snapshots.insert_snapshot(EpochSnapshot {
            epoch: 5,
            entries: vec![entry(1, even, 8)],
        });
        assert_eq!(run(&mut a, &ctx, even, &data), Err(Rejected(0x9b)));
        let epoch = ctx.snapshots.active_epoch;
        ctx.snapshots.insert_snapshot(EpochSnapshot {
            epoch,
            entries: vec![entry(1, ALIAS, 8)],
        });
        assert_eq!(run(&mut a, &ctx, even, &data), Err(Rejected(0x2b)));
        // The scan at 0x36ca838 continues after the first matching address.
        ctx.snapshots.insert_snapshot(EpochSnapshot {
            epoch,
            entries: vec![entry(1, even, 1), entry(2, even, 4), entry(3, odd, 1)],
        });
        assert_eq!(run(&mut a, &ctx, even, &data), Err(Rejected(0x94)));
        assert!(a.bridge_withdrawals.is_empty());
        let other = Withdrawal {
            amount: request.amount + 1,
            ..request
        };
        let pending = a.bridge_withdrawals.entry(key.clone()).or_default();
        pending.candidates.insert(other, BTreeMap::new());
        let mut changed = request;
        changed.recipient[19] ^= 1;
        pending.candidates.insert(changed, BTreeMap::new());
        let before = a.bridge_withdrawals.clone();
        assert_eq!(run(&mut a, &ctx, even, &data), Err(Rejected(0x94)));
        assert_eq!(a.bridge_withdrawals, before);
        a.bridge_withdrawals
            .get_mut(&key)
            .unwrap()
            .candidates
            .insert(request, BTreeMap::new());
        for v in [0, 27, 35] {
            data[88] = v;
            assert_eq!(run(&mut a, &ctx, even, &data), ok);
            let pending = &a.bridge_withdrawals[&key];
            assert_eq!(pending.selected, None);
            let votes = &pending.candidates[&request];
            assert_eq!(votes.len(), 1);
            assert_eq!(&votes[&[2; 32]][..], &data[24..89]);
        }
        data[88] = 1;
        assert_eq!(run(&mut a, &ctx, odd, &data), ok);
        let pending = &a.bridge_withdrawals[&key];
        assert_eq!(pending.selected, Some(request));
        assert_eq!(pending.candidates[&request].len(), 2);
        data[88] = 28;
        assert_eq!(run(&mut a, &ctx, odd, &data), ok);
        assert_eq!(
            a.bridge_withdrawals[&key].candidates[&request][&[3; 32]][64],
            28
        );
        a.bridge_withdrawals.get_mut(&key).unwrap().selected = Some(other);
        let before = a.bridge_withdrawals.clone();
        data[88] = 1;
        assert_eq!(run(&mut a, &ctx, odd, &data), ok);
        assert_eq!(a.bridge_withdrawals, before);
        count += 1;
    }
    assert_eq!(count, 12);
}

/// Vectors have fixed r = s = 1 and two valid recovery parities.
fn signed_vote(index: usize, row: usize, v: u8) -> ([u8; 160], Address) {
    let data =
        include_str!("../../../research/work-items/RE-012-node115-gossip-vote-hash/votes.tsv");
    let cols: Vec<_> = data.lines().nth(row + 1).unwrap().split('\t').collect();
    let mut action = bytes(index);
    action[8..40].fill(cols[1].parse().unwrap());
    put(&mut action, 40, cols[0].parse().unwrap());
    action[48] = 1;
    action[80] = 1;
    action[112] = v;
    let caller = address(cols[if matches!(v, 1 | 28) { 4 } else { 3 }]);
    (action, caller)
}

fn deliver_vote(
    gate: &mut Admission<'_>,
    context: &HandlerContext,
    index: usize,
    row: usize,
    v: u8,
) -> Result<HandlerResult<()>, DispatchError> {
    let (vote, caller) = signed_vote(index, row, v);
    gate.handle(
        ActionView::inline(&vote),
        caller,
        context,
        unexpected,
        |_| panic!("unexpected forwarding"),
    )
}

fn voting_epoch(context: &mut HandlerContext, rows: &[(u8, Address, u64)]) {
    use node115_staking::{EpochSnapshot, SnapshotStore, ValidatorEntry};
    let epoch = (1 << 40) + 9;
    context.snapshots = SnapshotStore::new(epoch);
    context.snapshots.insert_snapshot(EpochSnapshot {
        epoch,
        entries: rows
            .iter()
            .map(|&(k, signer, stake)| ValidatorEntry {
                key: [k; 32],
                signer,
                stake,
                hot_address: OTHER,
            })
            .collect(),
    });
}

#[test]
fn digest_membership_and_privileged_boundary_are_distinct() {
    use action_dispatch::digest_vote::Boundary;
    use l1_shared::chain_ext::{MAINNET_ADDRESSES, SANDBOX_ADDRESSES, TESTNET_ADDRESSES};
    let (_, caller) = signed_vote(86, 0, 0);
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(caller, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut c = HandlerContext {
        current_height: 65535,
        ..Default::default()
    };
    let no = Ok(HandlerResult::DigestVote { selected: false });
    for (mode, keys) in [
        (1, SANDBOX_ADDRESSES),
        (2, TESTNET_ADDRESSES),
        (3, MAINNET_ADDRESSES),
    ] {
        for key in keys {
            c.validator_signers = BTreeMap::from([(key, caller)]);
            c.mode_b9a = 0;
            assert_eq!(deliver_vote(&mut gate, &c, 86, 0, 0), Err(InvalidChain(0)));
            c.mode_b9a = mode;
            c.current_height = 65534;
            assert_eq!(deliver_vote(&mut gate, &c, 86, 0, 0), no);
            assert_eq!(gate.accounts.l1_hash_votes.boundary, Boundary::default());
            c.current_height = 65535;
            assert_eq!(deliver_vote(&mut gate, &c, 86, 0, 27), no);
            assert_eq!(gate.accounts.l1_hash_votes.boundary.digest, Some([0; 32]));
            assert!(gate.accounts.l1_hash_votes.heights().is_empty());
            gate.accounts.l1_hash_votes.boundary = Boundary::default();
            c.validator_signers.insert(USER, caller); // earlier key wins
            assert_eq!(deliver_vote(&mut gate, &c, 86, 0, 0), Err(Rejected(0x95)));
        }
    }
    c.validators.insert(USER);
    assert_eq!(deliver_vote(&mut gate, &c, 87, 0, 0), Err(MissingTime));
    c.now = action_dispatch::set_referrer::Moment::new(719163, 2, 3);
    assert_eq!(deliver_vote(&mut gate, &c, 87, 0, 0), no);
    let sig = gate
        .accounts
        .abci_digest_votes
        .signatures(65535, [0; 32])
        .unwrap();
    assert!(sig.by_key.is_empty());
    assert_eq!(sig.by_address.keys().copied().collect::<Vec<_>>(), [USER]);
    assert!(gate.accounts.l1_hash_votes.heights().is_empty());
}

#[test]
fn digest_selection_requires_a_crossing_and_keeps_the_two_trackers_independent() {
    use action_dispatch::digest_vote::Boundary;
    use action_dispatch::set_referrer::Moment;
    let (_, a) = signed_vote(86, 0, 0);
    let (_, b) = signed_vote(86, 0, 1);
    let (_, rival) = signed_vote(86, 1, 0);
    let privileged = l1_shared::chain_ext::MAINNET_ADDRESSES[0];
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(a, ALIAS), (b, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut c = HandlerContext {
        mode_b9a: 3,
        current_height: 65535,
        now: Moment::new(719163, 2, 3),
        validators: BTreeSet::from([USER, privileged]),
        validator_signers: BTreeMap::from([(privileged, a), (USER, b), ([0xff; 20], a)]),
        ..Default::default()
    };
    voting_epoch(&mut c, &[(1, a, 0), (2, a, 5), (3, b, 1), (4, rival, 0)]);
    let no = Ok(HandlerResult::DigestVote { selected: false });
    let yes = Ok(HandlerResult::DigestVote { selected: true });
    gate.accounts.abci_digest_votes.fraction = 0.5;
    assert_eq!(deliver_vote(&mut gate, &c, 87, 0, 0), no); // 5/6 stake, exactly 1/2 addresses
    assert_eq!(deliver_vote(&mut gate, &c, 87, 0, 27), no);
    let abci = &gate.accounts.abci_digest_votes;
    assert_eq!(abci.boundary.digest, Some([0; 32]));
    assert!(abci.selected_at.is_empty());
    let first = abci.signatures(65535, [0; 32]).unwrap();
    assert_eq!(first.by_key.len(), 1);
    assert_eq!(first.by_key[&[2; 32]][64], 27);
    assert_eq!(first.by_address[&privileged], first.by_key[&[2; 32]]);
    assert_eq!(deliver_vote(&mut gate, &c, 86, 0, 0), yes); // fraction zero
    assert_eq!(gate.accounts.l1_hash_votes.watermark, 65535);
    assert_eq!(gate.accounts.abci_digest_votes.watermark, 0);
    assert_eq!(deliver_vote(&mut gate, &c, 87, 0, 1), yes);
    let seal = Boundary {
        sealed: true,
        digest: None,
    };
    assert_eq!(gate.accounts.abci_digest_votes.boundary, seal);
    let time = c.now.unwrap();
    c.now = Moment::new(719163, 3, 0);
    assert_eq!(deliver_vote(&mut gate, &c, 87, 0, 28), no);
    assert_eq!(deliver_vote(&mut gate, &c, 87, 1, 0), no);
    assert_eq!(deliver_vote(&mut gate, &c, 87, 0, 0), no);
    let abci = &gate.accounts.abci_digest_votes;
    assert_eq!(abci.boundary, seal);
    assert_eq!(abci.selected_at[&65535], time);
    assert_eq!(abci.heights()[&65535].selected, Some([0; 32]));
    assert_eq!(abci.heights()[&65535].candidates.len(), 1);
    assert!(abci.signatures(65535, [1; 32]).is_none());
    let sig = abci.signatures(65535, [0; 32]).unwrap();
    assert_eq!(sig.by_address[&USER][64], 28);
    assert_eq!(sig.by_key[&[3; 32]][64], 28);
    assert_eq!(
        gate.accounts
            .l1_hash_votes
            .signatures(65535, [0; 32])
            .unwrap()
            .by_key
            .len(),
        1
    );
}

#[test]
fn digest_pruning_uses_the_selected_height_without_regressing_the_watermark() {
    use action_dispatch::set_referrer::Moment;
    for index in [86, 87] {
        let mut gate = Admission {
            overrides: Overrides::Tree(&BTreeMap::new()),
            aliases: empty_table(),
            restricted: &BTreeSet::new(),
            selector: &Default::default(),
            state: &mut state(),
            accounts: &mut Default::default(),
        };
        let mut c = HandlerContext {
            now: Moment::new(719163, 9, 8),
            current_height: 42,
            ..Default::default()
        };
        let tracker = |state: &action_dispatch::accounts::AccountState| {
            if index == 86 {
                state
                    .l1_hash_votes
                    .heights()
                    .keys()
                    .copied()
                    .collect::<Vec<_>>()
            } else {
                state
                    .abci_digest_votes
                    .heights()
                    .keys()
                    .copied()
                    .collect::<Vec<_>>()
            }
        };
        for (row, expected) in [
            (4, vec![0]),
            (5, vec![0, 49999]),
            (6, vec![0, 49999, 50000]),
            (7, vec![49999, 50000, 50001]),
            (2, vec![15534, 49999, 50000, 50001]),
            (3, vec![15534, 15535, 49999, 50000, 50001]),
            (0, vec![15535, 49999, 50000, 50001, 65535]),
            (4, vec![0, 15535, 49999, 50000, 50001, 65535]),
        ] {
            let (_, caller) = signed_vote(index, row, 0);
            voting_epoch(&mut c, &[(1, caller, 1)]);
            assert_eq!(
                deliver_vote(&mut gate, &c, index, row, 0),
                Ok(HandlerResult::DigestVote { selected: true })
            );
            assert_eq!(tracker(gate.accounts), expected);
        }
        let t = if index == 86 {
            &gate.accounts.l1_hash_votes
        } else {
            &gate.accounts.abci_digest_votes
        };
        assert_eq!(t.watermark, 65535);
        assert!(!t.boundary.sealed);
        assert!(t.signatures(15534, [0; 32]).is_none());
        assert!(t.signatures(15535, [0; 32]).is_some());
        assert_eq!(t.selected_at[&15534], c.now.unwrap());
    }
}

#[test]
fn sub_account_address_matches_the_abi_head_tail_and_digest_prefix() {
    use action_dispatch::{
        set_referrer::Moment,
        sub_accounts::{address_preimage, derive_address},
    };
    let vectors = include_str!(
        "../../../research/work-items/RE-010-node115-sub-account-handlers/addresses.txt"
    );
    let mut count = 0;
    for row in vectors.lines() {
        let cells: Vec<_> = row.split_whitespace().collect();
        let owner = address(cells[0]);
        let n = cells[1].parse().unwrap();
        let now = Moment::new(
            cells[2].parse().unwrap(),
            cells[3].parse().unwrap(),
            cells[4].parse().unwrap(),
        )
        .unwrap();
        let abi: [u8; 192] = std::array::from_fn(|i| hex(&cells[5][2 * i..2 * i + 2]) as u8);
        assert_eq!(address_preimage(owner, n, now), abi);
        assert_eq!(derive_address(owner, n, now), address(&cells[6][..40]));
        count += 1;
    }
    assert_eq!(count, 13);
}

fn sub_action(
    gate: &mut Admission<'_>,
    ctx: &HandlerContext,
    raw: &[u8],
    text: &[u8],
) -> Result<HandlerResult<()>, DispatchError> {
    gate.handle(
        ActionView {
            strings: &[(8, text)],
            ..ActionView::inline(raw)
        },
        USER,
        ctx,
        unexpected,
        |_| panic!("unexpected forwarding"),
    )
}

#[test]
fn create_sub_account_volume_settings_and_live_ownership_across_actions() {
    use action_dispatch::{
        schedule_cancel::Volume,
        set_referrer::Moment,
        sub_accounts::{derive_address, AccountSettings},
    };
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let now = Moment::new(719_163, 0, 0).unwrap();
    let mut ctx = HandlerContext {
        now: Some(now),
        ..Default::default()
    };
    let account = derive_address(USER, 0, now);
    let next = derive_address(USER, 1, now);
    let mut raw = bytes(6);
    put(&mut raw, 24, 101);
    gate.state.users.insert(account, None);
    assert_eq!(
        sub_action(&mut gate, &ctx, &raw, &[]),
        Err(DuplicateSubAccount(account))
    );
    gate.state.users.remove(&account);
    ctx.cancel_volumes.spot.insert(
        ALIAS,
        Volume {
            scaled: u64::MAX,
            raw: 0,
        },
    );
    ctx.cancel_volumes.spot.insert(
        USER,
        Volume {
            scaled: 9_999_999,
            raw: u64::MAX,
        },
    );
    assert_eq!(
        sub_action(&mut gate, &ctx, &raw, &[]),
        Err(SubAccountVolume {
            reported_bits: 99_999.99_f64.to_bits()
        })
    );
    ctx.cancel_volumes
        .perpetual
        .push(BTreeMap::from([(USER, Volume { scaled: 1, raw: 0 })]));
    let aliases = [AliasRow {
        key: account,
        target: OTHER,
        hash: 0,
    }];
    gate.aliases = AliasTable {
        rows: &aliases,
        ..empty_table()
    };
    assert_eq!(
        sub_action(&mut gate, &ctx, &raw, &[]),
        Err(DuplicateSubAccount(account))
    );
    gate.aliases = empty_table();
    assert_eq!(sub_action(&mut gate, &ctx, &raw, &[]), Err(Rejected(0x158)));
    assert!(gate.accounts.sub_accounts.children.is_empty());
    assert!(gate.accounts.rewards.spot.user_states.is_empty());
    let settings = AccountSettings {
        rates: [0.2; 5],
        extra: Some((1.try_into().unwrap(), [3.; 8])),
        factor: 1.,
    };
    gate.accounts.sub_accounts.settings.insert(USER, settings);
    put(&mut raw, 24, 2);
    assert_eq!(
        sub_action(&mut gate, &ctx, &raw, b"AB"),
        Ok(HandlerResult::SubAccountCreated(account))
    );
    assert_eq!(gate.accounts.sub_accounts.created[&account], now);
    assert_eq!(gate.accounts.sub_accounts.settings[&account], settings);
    assert_eq!(gate.state.users[&account], None);
    assert!(gate.accounts.rewards.spot.user_states[&account].is_empty());
    assert_eq!(
        gate.admit(&ActionView::inline(&bytes(0)), account, unexpected),
        Ok(USER)
    );
    ctx.cancel_volumes.spot.remove(&USER);
    ctx.cancel_volumes.spot.insert(
        account,
        Volume {
            scaled: u64::MAX,
            raw: 0,
        },
    );
    assert_eq!(
        sub_action(&mut gate, &ctx, &raw, b"ab"),
        Err(Rejected(0xe6))
    );
    assert!(!gate.state.users.contains_key(&next));
    gate.accounts.sub_accounts.settings.remove(&USER);
    assert_eq!(
        sub_action(&mut gate, &ctx, &raw, b"bc"),
        Ok(HandlerResult::SubAccountCreated(next))
    );
    assert!(!gate.accounts.sub_accounts.settings.contains_key(&next));
    assert_eq!(gate.accounts.sub_accounts.children[&USER][0].label, "AB");

    // Same indexed address, independent of the override for USER.
    let mut transfer = bytes(32);
    transfer[16..36].copy_from_slice(&account);
    put(&mut transfer, 8, 10_000);
    ctx.transfer_classes = BTreeMap::from([(USER, 0), (account, 0)]);
    assert_eq!(
        sub_action(&mut gate, &ctx, &transfer, &[]),
        Err(MissingDexRoot)
    );
}

#[test]
fn sub_account_caps_and_optional_rename_ordering() {
    use action_dispatch::{schedule_cancel::Volume, set_referrer::Moment};
    use vaults::sub_account::ExistingSubAccount;
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut ctx = HandlerContext {
        now: Moment::new(719_163, 0, 0),
        ..Default::default()
    };
    let rows = (3..13)
        .map(|i| ExistingSubAccount {
            address: [i; 20],
            label: format!("key{i}"),
        })
        .collect();
    gate.accounts.sub_accounts.children.insert(USER, rows);
    ctx.cancel_volumes.spot.insert(
        OTHER,
        Volume {
            scaled: 9_999_999_999,
            raw: 0,
        },
    );
    assert_eq!(
        sub_action(&mut gate, &ctx, &bytes(6), b""),
        Err(Rejected(0xe5))
    );
    ctx.cancel_volumes.spot.get_mut(&OTHER).unwrap().scaled += 1;
    assert_eq!(
        sub_action(&mut gate, &ctx, &bytes(6), b""),
        Err(Rejected(0xe8))
    );
    let mut rename = bytes(31);
    rename[32..52].copy_from_slice(&ALIAS);
    let missing = SubAccountNotRegistered {
        caller: USER,
        account: ALIAS,
    };
    put(&mut rename, 8, 1 << 63);
    put(&mut rename, 24, u64::MAX);
    assert_eq!(sub_action(&mut gate, &ctx, &rename, b""), Err(missing));
    rename[32..52].copy_from_slice(&OTHER);
    assert_eq!(
        sub_action(&mut gate, &ctx, &rename, b""),
        Ok(HandlerResult::Success)
    );
    assert_eq!(gate.accounts.sub_accounts.children[&USER][0].label, "key3");
    put(&mut rename, 8, 4);
    put(&mut rename, 24, 4);
    assert_eq!(
        sub_action(&mut gate, &ctx, &rename, b"Key3"),
        Err(Rejected(0xe6))
    );
    rename[32..52].copy_from_slice(&ALIAS);
    assert_eq!(
        sub_action(&mut gate, &ctx, &rename, b"KEY4"),
        Err(Rejected(0xe6))
    );
    assert_eq!(sub_action(&mut gate, &ctx, &rename, b"next"), Err(missing));
    put(&mut rename, 24, 17);
    assert_eq!(
        sub_action(&mut gate, &ctx, &rename, &[b'a'; 17]),
        Err(Rejected(0xe8))
    );
    put(&mut rename, 24, 101);
    assert_eq!(
        sub_action(&mut gate, &ctx, &rename, &[]),
        Err(Rejected(0x158))
    );
    rename[32..52].copy_from_slice(&OTHER);
    let text = "é".repeat(8);
    put(&mut rename, 24, 16);
    assert_eq!(
        sub_action(&mut gate, &ctx, &rename, text.as_bytes()),
        Ok(HandlerResult::Success)
    );
    assert_eq!(gate.accounts.sub_accounts.children[&USER][0].label, text);
    assert_eq!(
        sub_action(&mut gate, &ctx, &rename, text.to_uppercase().as_bytes()),
        Err(Rejected(0xe6))
    );
    assert_eq!(
        sub_action(&mut gate, &ctx, &rename[..51], text.as_bytes()),
        Err(Truncated)
    );
}

#[test]
fn sub_account_usd_checks_both_classes_then_amount_ownership_quantity_and_counters() {
    use node115_quantity_source::{Account, Context};
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &SelectorState {
            sends_disabled: true,
            ..Default::default()
        },
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut ctx = HandlerContext {
        transfer_classes: BTreeMap::from([(USER, 4), (OTHER, 3)]),
        ..Default::default()
    };
    let mut raw = bytes(32);
    raw[16..36].copy_from_slice(&OTHER);
    put(&mut raw, 8, LIMIT);
    assert_eq!(sub_action(&mut gate, &ctx, &raw, &[]), Err(Rejected(0x185)));
    ctx.flag_7b8 = true;
    assert_eq!(sub_action(&mut gate, &ctx, &raw, &[]), Err(Rejected(0x185)));
    ctx.flag_7b9 = true;
    assert_eq!(sub_action(&mut gate, &ctx, &raw, &[]), Err(Overflow(LIMIT)));
    put(&mut raw, 8, 0);
    assert_eq!(sub_action(&mut gate, &ctx, &raw, &[]), Err(Rejected(0x32)));
    put(&mut raw, 8, 20_001);
    assert_eq!(
        sub_action(&mut gate, &ctx, &raw, &[]),
        Err(InvalidSubAccountTransfer {
            from: OTHER,
            to: USER
        })
    );
    raw[36] = 1;
    assert_eq!(
        sub_action(&mut gate, &ctx, &raw, &[]),
        Err(InvalidSubAccountTransfer {
            from: USER,
            to: OTHER
        })
    );
    gate.aliases = AliasTable {
        rows: &[AliasRow {
            key: OTHER,
            target: USER,
            hash: 0,
        }],
        ..empty_table()
    };
    let before = Context {
        accounts: BTreeMap::from([(
            USER,
            Account {
                base: 25_000,
                positions: vec![],
            },
        )]),
        reserves: BTreeMap::from([(USER, 5000)]),
        oracles: vec![],
        cap: 0,
    };
    gate.accounts.weight_ledger = Some(before.clone());
    assert_eq!(sub_action(&mut gate, &ctx, &raw, &[]), Err(Rejected(0x34)));
    assert_eq!(gate.accounts.weight_ledger.as_ref(), Some(&before));
    assert!(gate.state.user_value.is_empty());
    gate.state.secondary_value.insert(USER, i64::MIN + 1);
    gate.state.secondary_value.insert(OTHER, i64::MAX - 1);
    put(&mut raw, 8, 20_000);
    assert_eq!(
        sub_action(&mut gate, &ctx, &raw, &[]),
        Ok(HandlerResult::Success)
    );
    assert_eq!(
        gate.state.user_value,
        BTreeMap::from([(USER, -2), (OTHER, 2)])
    );
    assert_eq!(
        gate.state.secondary_value,
        BTreeMap::from([(USER, i64::MIN), (OTHER, i64::MAX)])
    );
    raw[36] = 0;
    put(&mut raw, 8, 19_999);
    assert_eq!(
        sub_action(&mut gate, &ctx, &raw, &[]),
        Ok(HandlerResult::Success)
    );
    assert_eq!(
        gate.state.user_value,
        BTreeMap::from([(USER, -1), (OTHER, 1)])
    );
    let ledger = gate.accounts.weight_ledger.as_ref().unwrap();
    assert_eq!(
        (ledger.accounts[&USER].base, ledger.accounts[&OTHER].base),
        (24_999, 1)
    );
    assert!(!ledger.accounts.contains_key(&ALIAS));
    assert_eq!(sub_action(&mut gate, &ctx, &raw[..36], &[]), Err(Truncated));
}

fn vault_action<'a>(
    gate: &mut Admission<'_>,
    ctx: &HandlerContext,
    action: ActionView<'a>,
) -> Result<HandlerResult<HandlerArgs<'a>>, DispatchError> {
    gate.handle(action, USER, ctx, unexpected, |call| {
        assert_eq!((call.original, call.effective), (USER, ALIAS));
        call.arguments
    })
}

#[test]
fn vault_modify_preserves_absent_flags_and_requires_the_original_leader() {
    use action_dispatch::vault::Vault;
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let ctx = HandlerContext::default();
    let mut raw = bytes(43);
    raw[10..30].copy_from_slice(&OTHER);
    let mut run = |gate: &mut Admission<'_>, flags: [u8; 2]| {
        raw[8..10].copy_from_slice(&flags);
        vault_action(gate, &ctx, ActionView::inline(&raw))
            .map(|result| assert_eq!(result, HandlerResult::Success))
    };
    assert_eq!(run(&mut gate, [1, 1]), Err(UnknownVault(OTHER)));
    gate.accounts.vaults.rows.insert(
        OTHER,
        Vault {
            address: ALIAS,
            leader: ALIAS,
            closed: true,
            ..Default::default()
        },
    );
    assert_eq!(run(&mut gate, [1, 1]), Err(Rejected(0x11)));
    gate.accounts.vaults.rows.get_mut(&OTHER).unwrap().leader = USER;
    run(&mut gate, [1, 1]).unwrap();
    assert!(!gate.accounts.vaults.rows[&OTHER].allow_deposits);
    gate.accounts.vaults.rows.get_mut(&OTHER).unwrap().address = OTHER;
    for (flags, expected) in [
        ([1, 2], (true, false)),
        ([2, 1], (true, true)),
        ([0, 2], (false, true)),
        ([2, 0], (false, false)),
    ] {
        run(&mut gate, flags).unwrap();
        let row = &gate.accounts.vaults.rows[&OTHER];
        assert_eq!((row.allow_deposits, row.always_close_on_withdraw), expected);
        assert!(row.closed);
    }
    assert_eq!(run(&mut gate, [1, 3]), Err(InvalidRows));
    assert!(!gate.accounts.vaults.rows[&OTHER].allow_deposits);
}

#[test]
fn net_child_vault_positions_checks_assets_then_parent_then_subset() {
    use action_dispatch::vault::Vault;
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let ctx = HandlerContext::default();
    let mut raw = bytes(13);
    let mut rows = Vec::new();
    let mut run = |gate: &mut Admission<'_>, count: u64, assets: &[u32], children: &[Address]| {
        put(&mut raw, 0x18, count);
        put(&mut raw, 0x30, assets.len() as u64);
        rows.clear();
        rows.extend(assets.iter().flat_map(|a| a.to_le_bytes()));
        rows.extend_from_slice(children.as_flattened());
        vault_action(
            gate,
            &ctx,
            ActionView {
                rows: &rows,
                ..ActionView::inline(&raw)
            },
        )
        .map(|r| match r {
            HandlerResult::Success => None,
            HandlerResult::Forwarded(HandlerArgs::NetChildVaultPositions(request)) => {
                Some((request.perps, request.children))
            }
            _ => panic!(),
        })
    };
    for (assets, expected) in [
        (vec![0; 10_001], Rejected(0x158)),
        (vec![110_002], AssetOutOfRange(10_002)),
        (vec![110_000], NamedDexPerp(10_000)),
        (vec![10_000], Rejected(0x174)),
        (vec![10_001], Rejected(0x195)),
        (vec![0, 1], Rejected(0x158)),
    ] {
        assert_eq!(run(&mut gate, 10_001, &assets, &[]), Err(expected));
    }
    assert_eq!(run(&mut gate, 0, &[], &[]), Err(UnknownVault(USER)));
    gate.accounts.vaults.rows.insert(USER, Vault::default());
    assert_eq!(run(&mut gate, 0, &[], &[]), Err(Rejected(0x18)));
    gate.accounts.vaults.rows.get_mut(&USER).unwrap().mode = 2;
    assert_eq!(run(&mut gate, 1, &[], &[OTHER]), Err(Rejected(0x1b)));
    gate.accounts
        .vaults
        .rows
        .get_mut(&USER)
        .unwrap()
        .children
        .extend([ALIAS, OTHER]);
    assert_eq!(run(&mut gate, 1, &[1], &[OTHER]), Ok(None));
    assert_eq!(run(&mut gate, 2, &[], &[ALIAS, OTHER]), Ok(None));
    assert_eq!(run(&mut gate, 2, &[1], &[OTHER, ALIAS]), Err(InvalidRows));
    assert_eq!(
        run(&mut gate, 2, &[1, 1], &[ALIAS, OTHER]),
        Err(InvalidRows)
    );
    assert_eq!(
        run(&mut gate, 2, &[1, 9999], &[ALIAS, OTHER]),
        Ok(Some((
            BTreeSet::from([1, 9999]),
            BTreeSet::from([ALIAS, OTHER])
        )))
    );
}

#[path = "handler_admission/vault.rs"]
mod vault;

#[path = "handler_admission/deposit.rs"]
mod deposit;
#[path = "handler_admission/gossip_bid.rs"]
mod gossip_bid;
#[path = "handler_admission/borrow_lend.rs"]
mod borrow_lend;

#[path = "handler_admission/reference_prices.rs"]
mod reference_prices;

#[path = "handler_admission/fees.rs"]
mod fees;

#[path = "handler_admission/force_epoch.rs"]
mod force_epoch;

#[path = "handler_admission/agent.rs"]
mod agent;

#[test]
fn role_dispatch_precedes_continuation() {
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &SelectorState::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let mut request = bytes(84);
    put(&mut request, 8, 3);
    assert_eq!(
        gate.handle(
            ActionView::inline(&request),
            USER,
            &HandlerContext::default(),
            unexpected,
            |_| ()
        ),
        Err(Rejected(0xfa))
    );
}

#[test]
fn role_dispatch_matches_inner_elf_decisions() {
    use action_dispatch::{action_wire::user::Aqav2Role, schedule_cancel::Volume};
    let log = include_str!(
        "../../../research/work-items/RE-010-node115-exchange-aqav2/dispatch/static.log"
    );
    let mut totals = [0; 2];
    for line in log.lines().filter_map(|s| s.strip_prefix("case ")) {
        let mut fields = line.split_whitespace();
        let [chain, size, token, role, dup, balance, cost, tag, error, member]: [u64; 10] =
            std::array::from_fn(|_| fields.next().unwrap().parse().unwrap());
        let user = address("0707070707070707070707070707070707070701");
        let mut gate = Admission {
            overrides: Overrides::Tree(&BTreeMap::from([(user, ALIAS)])),
            aliases: empty_table(),
            restricted: &BTreeSet::new(),
            selector: &SelectorState::default(),
            state: &mut state(),
            accounts: &mut Default::default(),
        };
        gate.state.spot.frozen.resize(size as usize, None);
        let mut ctx = HandlerContext {
            mode_b9a: chain as u8,
            ..Default::default()
        };
        ctx.stake_counts.insert(user, [0; 4]);
        ctx.cancel_volumes.spot.insert(
            user,
            Volume {
                scaled: cost,
                raw: 0,
            },
        );
        gate.accounts.staking.user_balances.insert(user, balance);
        if dup == 1 {
            gate.accounts.aqav2_roles.insert(user, Aqav2Role::Technical);
        }
        let mut request = bytes(84);
        put(&mut request, 8, token);
        request[16] = role as u8;
        let got = gate.handle(
            ActionView::inline(&request[..17]),
            user,
            &ctx,
            unexpected,
            |_| (),
        );
        let expected = match tag {
            14 => Ok(HandlerResult::Success),
            15 => Err(Rejected(error as u16)),
            _ => panic!("{line}"),
        };
        assert_eq!(got, expected, "{line}");
        totals[(tag - 14) as usize] += 1;
        assert_eq!(gate.accounts.aqav2_roles.len(), member as usize);
        if member == 1 {
            let stored = gate.accounts.aqav2_roles[&user];
            assert_eq!(
                fields.next().unwrap(),
                format!(
                    "0707070707070707070707070707070707070701/0/{}",
                    stored as u8
                )
            );
        }
        assert!(fields.next().is_none());
        if tag == 14 {
            // A new role reserves one unit even with the old count snapshot.
            if cost == 0 && chain == 0 && balance == 200_000 {
                ctx.now = action_dispatch::set_referrer::Moment::new(719_165, 1, 99);
                gate.accounts.staking.native_token_exists = true;
                let mut withdrawal = bytes(61);
                put(&mut withdrawal, 40, 1);
                assert_eq!(
                    gate.handle(ActionView::inline(&withdrawal), user, &ctx, unexpected, |_| ()),
                    Err(Rejected(0x142))
                );
            }
            request[16] ^= 1;
            assert_eq!(
                gate.handle(ActionView::inline(&request), user, &ctx, unexpected, |_| ()),
                Err(Rejected(0x102))
            );
        }
    }
    assert_eq!(totals, [24, 48]);
}

#[path = "handler_admission/finalization.rs"]
mod finalization;
