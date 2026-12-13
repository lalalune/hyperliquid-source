//! RE-010. Central arm 89 admission, error precedence and exchange input.
use action_dispatch::{
    aliases::{AliasTable, Overrides},
    checks::{DexState, TradingState, APPROVAL_REQUIRED},
    selection::{ActionView, Admission, DispatchError, HandlerArgs, HandlerContext, HandlerResult},
    trailing_stop::{Order, Retracement},
};
use std::collections::BTreeMap;
use DispatchError::Rejected;

fn state() -> TradingState {
    let mut state = TradingState::default();
    state.dexes.push(DexState {
        market_count: 2,
        ..Default::default()
    });
    state.spot.pairs.push([1, 0]);
    state.spot.frozen = vec![None, None];
    state.users.insert([0x91; 20], None);
    state
}

fn settings(decimals: u8) -> HandlerContext {
    let mut context = HandlerContext {
        trailing_stop_enabled: true,
        ..Default::default()
    };
    context.twap.perp_decimals.insert(1, decimals);
    context
}

struct Input<'a> {
    asset: u32,
    size: &'a str,
    buy: bool,
    reduce: bool,
    activation: Option<&'a str>,
    quote: bool,
    retracement: &'a str,
}

impl Default for Input<'_> {
    fn default() -> Self {
        Self {
            asset: 1,
            size: "1",
            buy: true,
            reduce: false,
            activation: None,
            quote: false,
            retracement: "1%",
        }
    }
}

impl Input<'_> {
    fn send(
        &self,
        state: &mut TradingState,
        context: &HandlerContext,
    ) -> Result<Order, DispatchError> {
        let mut raw = [0u8; 96];
        raw[0] = 0xdf;
        raw[8] = self.quote as u8;
        raw[0x58..0x5c].copy_from_slice(&self.asset.to_le_bytes());
        raw[0x5c] = self.buy as u8;
        raw[0x5d] = self.reduce as u8;
        let mut strings = Vec::new();
        for (at, text) in [
            (0x10, Some(self.retracement)),
            (0x28, Some(self.size)),
            (0x40, self.activation),
        ] {
            let n = text.map_or(1u64 << 63, |s| s.len() as u64);
            raw[at..at + 8].copy_from_slice(&n.to_le_bytes());
            raw[at + 16..at + 24].copy_from_slice(&n.to_le_bytes());
            if let Some(s) = text {
                strings.push((at, s.as_bytes()));
            }
        }
        let user = [0x71; 20];
        let other = [0x91; 20];
        let mut gate = Admission {
            overrides: Overrides::Tree(&BTreeMap::from([(user, other)])),
            aliases: AliasTable {
                rows: &[],
                controls: &[],
                buckets: &[],
                seeds: [0; 2],
            },
            selector: &Default::default(),
            restricted: &Default::default(),
            state,
            accounts: &mut Default::default(),
        };
        let result = gate.handle(
            ActionView {
                strings: &strings,
                ..ActionView::inline(&raw)
            },
            user,
            context,
            |_, _| unreachable!(),
            |call| {
                assert_eq!(
                    (call.arm.index, call.original, call.effective),
                    (89, user, other)
                );
                let HandlerArgs::TrailingStop(order) = call.arguments else {
                    panic!("missing trailing-stop request")
                };
                order
            },
        )?;
        let HandlerResult::Forwarded(order) = result else {
            panic!("unexpected completion")
        };
        Ok(order)
    }

    fn submit(&self) -> Result<Order, DispatchError> {
        self.send(&mut state(), &settings(2))
    }
}

#[test]
fn both_shared_checks_precede_feature_and_market_guards() {
    let mut exchange = state();
    let disabled = HandlerContext::default();
    let input = Input {
        reduce: true,
        ..Default::default()
    };
    exchange.dexes[0].approvals = Some(BTreeMap::new());
    assert_eq!(
        input.send(&mut exchange, &disabled),
        Err(Rejected(APPROVAL_REQUIRED))
    );
    exchange.dexes[0].approvals = None;
    assert_eq!(input.send(&mut exchange, &disabled), Err(Rejected(0xdf)));
    assert_eq!(exchange.users[&[0x91; 20]], Some(true));
    let spot = Input {
        asset: 10_000,
        size: "bad",
        ..Default::default()
    };
    assert_eq!(spot.send(&mut state(), &disabled), Err(Rejected(0xdf)));
    assert_eq!(
        spot.submit(),
        Err(DispatchError::PerpOnly("Placing trailing stop orders"))
    );
    let invalid = Input {
        asset: 2,
        ..Default::default()
    };
    assert_eq!(
        invalid.send(&mut state(), &disabled),
        Err(DispatchError::AssetOutOfRange(2))
    );
}

#[test]
fn size_is_exact_and_zero_has_no_reduce_only_exception() {
    for (size, code) in [
        ("", 0xac),
        ("not numeric", 0xac),
        ("-1", 0xac),
        ("0.000000001", 0xac),
        ("1234567890.00000001", 0xac),
        ("0.00000001", 0x6a),
        ("1.001", 0x6a),
        ("0", 0x62),
        ("-0.00", 0x62),
    ] {
        let input = Input {
            size,
            reduce: true,
            activation: Some("invalid"),
            ..Default::default()
        };
        assert_eq!(input.submit(), Err(Rejected(code)), "{size}");
    }
    assert_eq!(
        Input {
            size: "1.2300",
            ..Default::default()
        }
        .submit()
        .unwrap()
        .lots,
        123
    );
    assert_eq!(
        Input {
            size: "500.00",
            ..Default::default()
        }
        .submit()
        .unwrap()
        .lots,
        50_000
    );
    assert_eq!(
        Input::default().send(&mut state(), &settings(9)),
        Err(Rejected(0x6a))
    );
}

#[test]
fn percent_boundary_and_precision() {
    for (text, expected) in [
        ("0%", Err(Rejected(0xde))),
        ("0.001%", Ok(1)),
        ("50%", Ok(50_000)),
        ("50.001%", Err(Rejected(0xde))),
        ("0.0001%", Err(Rejected(0x13b))),
        ("25", Err(Rejected(0x13b))),
    ] {
        let result = Input {
            retracement: text,
            ..Default::default()
        }
        .submit();
        assert_eq!(
            result.map(|o| o.retracement),
            expected.map(Retracement::Percent),
            "{text}"
        );
    }
}

#[test]
fn price_scaling_half_even_and_exchange_layout() {
    let input = Input {
        size: "0.01",
        buy: false,
        reduce: true,
        activation: Some("20.00015"),
        quote: true,
        retracement: "0.00025",
        ..Default::default()
    };
    assert_eq!(
        input.submit(),
        Ok(Order {
            retracement: Retracement::Price(2),
            perp: 1,
            lots: 1,
            activation: 200002,
            is_sell: true,
            reduce_only: true
        })
    );
    let normal = Input::default().submit().unwrap();
    assert_eq!(
        (normal.activation, normal.is_sell, normal.reduce_only),
        (0, false, false)
    );
    assert_eq!(
        Input {
            quote: true,
            retracement: "0.00005",
            ..Default::default()
        }
        .submit(),
        Err(Rejected(0xad))
    );
    let mut exchange = state();
    exchange.dexes.push(DexState {
        market_count: 1,
        ..Default::default()
    });
    let mut context = settings(2);
    context.twap.perp_decimals.insert(10000, 4);
    let order = Input {
        asset: 110000,
        ..input
    }
    .send(&mut exchange, &context);
    assert_eq!(order, Err(Rejected(0xad)));
}

#[test]
fn activation_precedes_retracement_and_empty_is_present() {
    for (text, code) in [("", 0xb0), ("0", 0xad), ("bad", 0xb0), ("-1", 0xad)] {
        let input = Input {
            activation: Some(text),
            retracement: "0%",
            ..Default::default()
        };
        assert_eq!(input.submit(), Err(Rejected(code)), "{text}");
    }
    let hundred = format!("{}1", "0".repeat(99));
    let too_long = format!("{hundred}0");
    for quote in [true, false] {
        for input in [
            Input {
                size: &too_long,
                quote,
                ..Default::default()
            },
            Input {
                size: &hundred,
                activation: Some(&too_long),
                quote,
                ..Default::default()
            },
            Input {
                retracement: &too_long,
                quote,
                ..Default::default()
            },
        ] {
            assert_eq!(input.submit(), Err(Rejected(0x158)));
        }
    }
}

#[test]
fn direct_and_timed_trace_vectors_reach_the_same_public_result() {
    let rows = include_str!(
        "../../../research/work-items/RE-010-node115-trailing-stop-handler/vectors.tsv"
    );
    let mut forward = 0;
    let mut seen = 0;
    for row in rows.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        let n = |i: usize| fields[i].parse::<u64>().unwrap();
        let text = |i: usize| if fields[i] == "_" { "" } else { fields[i] };
        let input = Input {
            asset: n(1) as u32,
            size: text(3),
            quote: n(4) == 1,
            retracement: text(5),
            activation: (text(6) != "-").then_some(text(6)),
            buy: n(7) == 1,
            reduce: n(8) == 1,
        };
        let mut context = settings(n(2) as u8);
        context.trailing_stop_enabled = n(0) == 1;
        context.twap.perp_decimals.insert(10000, n(2) as u8);
        let mut state = state();
        state.dexes.push(DexState {
            market_count: 1,
            ..Default::default()
        });
        let expected = match n(9) {
            0x104 => Err(DispatchError::PerpOnly("Placing trailing stop orders")),
            0x1a2 => {
                forward += 1;
                Ok(Order {
                    retracement: match n(10) {
                        0 => Retracement::Percent(n(11)),
                        1 => Retracement::Price(n(11)),
                        _ => unreachable!(),
                    },
                    perp: n(12) as usize,
                    lots: n(13),
                    activation: n(14),
                    is_sell: n(15) != 0,
                    reduce_only: n(16) != 0,
                })
            }
            status => Err(Rejected(status as u16)),
        };
        assert_eq!(input.send(&mut state, &context), expected, "{row}");
        seen += 1;
    }
    assert_eq!((seen, forward), (86, 40));
}
