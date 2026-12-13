//! RE-010. The order vector, builder and grouping share one 88-byte payload.
use action_dispatch::{
    action_wire::{
        delay::DelayConfig,
        user::orders::{Builder, BuilderShare, Grouping},
    },
    checks::Market,
};
use action_dispatch::{
    aliases::{AliasTable, Overrides},
    checks::{DexState, TradingState},
    selection::{
        ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult,
        SelectorState,
    },
};
use std::collections::{BTreeMap, BTreeSet};

const ORIGINAL: [u8; 20] = [0x51; 20];
const EFFECTIVE: [u8; 20] = [0x76; 20];

fn header(count: u64) -> [u8; 96] {
    let mut bytes = [0; 96];
    bytes[0] = 0x94;
    bytes[24..32].copy_from_slice(&count.to_le_bytes());
    bytes[32..40].copy_from_slice(&(1u64 << 63).to_le_bytes());
    bytes
}

fn row(asset: u32) -> [u8; 56] {
    let mut b = [0; 56];
    b[9] = 2;
    b[32..36].copy_from_slice(&asset.to_le_bytes());
    b[54] = 1;
    b
}

fn state() -> TradingState {
    let mut state = TradingState::default();
    state.dexes.push(DexState {
        market_count: 100,
        ..Default::default()
    });
    state.spot.pairs.push([0, 1]);
    state.spot.frozen = vec![None, None];
    state.users.insert(EFFECTIVE, None);
    state
}

fn handle<'a>(
    state: &mut TradingState,
    view: ActionView<'a>,
    context: &HandlerContext,
    selector: &SelectorState,
    restricted: bool,
) -> Result<HandlerResult<HandlerArgs<'a>>, DispatchError> {
    let mut blocked = BTreeSet::new();
    if restricted {
        blocked.insert(EFFECTIVE);
    }
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(ORIGINAL, EFFECTIVE)])),
        aliases: AliasTable {
            rows: &[],
            controls: &[],
            buckets: &[],
            seeds: [0; 2],
        },
        selector,
        restricted: &blocked,
        state,
        accounts: &mut Default::default(),
    };
    gate.handle(
        view,
        ORIGINAL,
        context,
        |_, _| panic!("unexpected lookup"),
        |call| {
            assert_eq!(call.arm.index, 14);
            assert_eq!((call.original, call.effective), (ORIGINAL, EFFECTIVE));
            call.arguments
        },
    )
}

#[test]
fn empty_order_batch_ends_inside_the_handler() {
    let b = header(0);
    let result = handle(
        &mut state(),
        ActionView::inline(&b),
        &Default::default(),
        &Default::default(),
        true,
    );
    assert_eq!(result, Ok(HandlerResult::OrderRejected(0x6e)));
}

#[test]
fn disabled_spot_orders_end_inside_the_handler() {
    let b = header(1);
    let rows = row(10_000);
    let view = ActionView {
        rows: &rows,
        ..ActionView::inline(&b)
    };
    let selector = SelectorState {
        sends_disabled: true,
        ..Default::default()
    };
    let result = handle(&mut state(), view, &Default::default(), &selector, true);
    assert_eq!(result, Ok(HandlerResult::OrderRejected(0x108)));
}

#[test]
fn first_market_selects_the_path_after_all_rows_are_admitted() {
    let b = header(2);
    let mut rows = [row(42), row(10_000)];
    let selector = SelectorState {
        sends_disabled: true,
        ..Default::default()
    };
    let mut state = state();
    let run = |state: &mut TradingState, rows: &[[u8; 56]; 2]| {
        let view = ActionView {
            rows: rows.as_flattened(),
            ..ActionView::inline(&b)
        };
        handle(state, view, &Default::default(), &selector, true).map(|r| match r {
            HandlerResult::Forwarded(HandlerArgs::Order(batch)) => Ok(batch.first_market),
            HandlerResult::OrderRejected(tag) => Err(tag),
            _ => panic!("wrong order handler"),
        })
    };
    assert_eq!(run(&mut state, &rows), Ok(Ok(Market::Perp(42))));
    rows.swap(0, 1);
    assert_eq!(run(&mut state, &rows), Ok(Err(0x108)));
    rows[1][54] = 0;
    assert_eq!(run(&mut state, &rows), Err(DispatchError::Rejected(0x120)));
    rows[1][54] = 1;
    state.spot.frozen[1] = Some(BTreeSet::from([EFFECTIVE]));
    assert_eq!(run(&mut state, &rows), Err(DispatchError::Rejected(0x16e)));
    state.spot.frozen[1] = None;
    rows[1] = row(100);
    assert_eq!(
        run(&mut state, &rows),
        Err(DispatchError::AssetOutOfRange(100))
    );
}

#[test]
fn rows_and_shares_are_copied_in_order() {
    let mut b = header(3);
    b[32..40].copy_from_slice(&3u64.to_le_bytes());
    b[48..56].copy_from_slice(&2u64.to_le_bytes());
    b[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
    b[64..84].fill(0x8a);
    b[88..92].copy_from_slice(&2u32.to_le_bytes());
    b[92..96].fill(0xff);
    let mut shares = [0; 64];
    for (i, record) in shares.chunks_exact_mut(32).enumerate() {
        record[..8].copy_from_slice(&(100 + i as u64).to_le_bytes());
        record[8..28].fill(21 + i as u8);
        record[28..].fill(0xff);
    }
    let mut rows = [row(42), row(7), row(42)];
    rows[0][0] = 1;
    rows[2][36..52].fill(0xaa);
    for r in &mut rows {
        r[55] = 0xcc;
    }
    let detached: &[(usize, &[u8])] = &[(0x20, &shares)];
    let action = ActionView {
        rows: rows.as_flattened(),
        strings: detached,
        ..ActionView::inline(&b)
    };
    let r = handle(
        &mut state(),
        action,
        &Default::default(),
        &Default::default(),
        true,
    )
    .unwrap();
    let HandlerResult::Forwarded(HandlerArgs::Order(batch)) = r else {
        panic!("no batch")
    };
    shares.fill(0);
    for r in &mut rows {
        r[55] = 0;
    }
    assert_eq!(batch.rows, rows);
    assert_eq!(batch.first_market, Market::Perp(42));
    assert_eq!(batch.grouping, Grouping::PositionTpsl);
    assert_eq!(
        batch.builder,
        Some(Builder {
            builder: [0x8a; 20],
            fee: u64::MAX,
            shares: vec![
                BuilderShare {
                    share: 100,
                    builder: [21; 20]
                },
                BuilderShare {
                    share: 101,
                    builder: [22; 20]
                },
            ]
        })
    );
}

#[test]
fn absent_builder_skips_the_inactive_length_and_non_priority_ignores_the_bid() {
    let mut b = header(1);
    b[48..56].fill(0xff);
    b[88] = 1;
    b[92..96].fill(0xff);
    let mut r = row(10_000);
    r[9] = 1;
    let view = ActionView {
        rows: &r,
        ..ActionView::inline(&b)
    };
    let result = handle(
        &mut state(),
        view,
        &Default::default(),
        &Default::default(),
        false,
    )
    .unwrap();
    let HandlerResult::Forwarded(HandlerArgs::Order(batch)) = result else {
        panic!("no batch")
    };
    assert_eq!(batch.first_market, Market::Spot(0));
    assert_eq!(batch.grouping, Grouping::NormalTpsl);
    assert_eq!(batch.builder, None);
}

#[test]
fn missing_inputs_do_not_produce_native_rejections() {
    let mut b = header(1);
    let r = row(10_000);
    let run = |b: &[u8]| {
        let view = ActionView {
            rows: &r,
            ..ActionView::inline(b)
        };
        handle(
            &mut state(),
            view,
            &Default::default(),
            &Default::default(),
            false,
        )
        .unwrap_err()
    };
    b[88] = 3;
    b[92] = 1;
    assert_eq!(run(&b), DispatchError::MissingOrderDelay);
    assert_eq!(run(&b[..95]), DispatchError::Truncated);
    b[88] = 4;
    assert_eq!(run(&b), DispatchError::InvalidGrouping(4));
    b[88] = 0;
    b[32..40].fill(0);
    b[48] = 1;
    assert_eq!(run(&b), DispatchError::InvalidReference(0x20));
    b[48..56].fill(0xff);
    assert_eq!(run(&b), DispatchError::InvalidRows);
}

#[test]
fn replay_the_order_delay_traces_through_the_central_handler() {
    // Unlike timing classification, this entry selects all markets and
    // rejects an empty batch before it calls 0x3bf0630.
    let mut counts = [0; 4];
    let traces = include_str!(
        "../../../research/work-items/RE-010-node115-action-delay-seconds/seconds.tsv"
    );
    let mut state = state();
    state.dexes.resize_with(9990, Default::default);
    state.dexes[9989].market_count = 10_000;
    for line in traces.lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        if f[0] != "14" {
            continue;
        }
        let mut rows = Vec::new();
        let mut selector = SelectorState::default();
        let mut invalid = false;
        for record in f[9].split(';').filter(|r| *r != "-") {
            let v: Vec<u32> = record.split(',').map(|s| s.parse().unwrap()).collect();
            let mut r = row(v[2]);
            r[9] = v[0] as u8;
            r[0] = v[1] as u8;
            if v[2] >= 100_000_000 {
                let n = v[2] - 100_000_000;
                let id = ((n / 10) as usize, (n % 10) as u8);
                invalid |= id.1 > 1;
                selector.outcomes.insert(id, 0);
                selector.token_outcomes.insert(0, id);
            }
            rows.push(r);
        }
        let mut b = header(rows.len() as u64);
        b[88..92].copy_from_slice(&f[3].parse::<u32>().unwrap().to_le_bytes());
        b[92..96].copy_from_slice(&f[4].parse::<u32>().unwrap().to_le_bytes());
        let ctx = HandlerContext {
            order_delay: Some(DelayConfig {
                cap_priority: f[5] == "1",
                minimum_delay: f[6].parse().unwrap(),
                default_delay: f[7].parse().unwrap(),
                maximum_priority: f[8].parse().unwrap(),
            }),
            ..Default::default()
        };
        let action = ActionView {
            rows: rows.as_flattened(),
            ..ActionView::inline(&b)
        };
        let r = handle(&mut state, action, &ctx, &selector, true);
        if invalid {
            assert_eq!(r, Err(DispatchError::Rejected(0x195)), "{line}");
            counts[0] += 1;
        } else if rows.is_empty() {
            assert_eq!(r, Ok(HandlerResult::OrderRejected(0x6e)), "{line}");
            counts[1] += 1;
        } else if f[11] == "418" {
            assert!(
                matches!(r, Ok(HandlerResult::Forwarded(HandlerArgs::Order(_)))),
                "{line}"
            );
            counts[2] += 1;
        } else {
            assert_eq!(
                r,
                Ok(HandlerResult::OrderRejected(f[11].parse().unwrap())),
                "{line}"
            );
            counts[3] += 1;
        }
    }
    assert_eq!(counts, [9, 16, 60, 38]);
}
