use super::*;
use action_dispatch::{
    reference_oracle::{
        Diagnostic, MarkAverage, MarketInputs, PerpBook, PriceInputs, ReferenceContext,
        ReferenceKey as Key, SpotBook, Update,
    },
    set_referrer::Moment,
};
use l1_shared::decimal_scaler::Decimal96;

fn example(n: usize) -> (ReferenceContext, Update, PriceInputs) {
    (
        ReferenceContext {
            names: (0..n).map(|i| i.to_string().into_bytes()).collect(),
            ..Default::default()
        },
        Update {
            now: Moment::new(719_166, 0, 0).unwrap(),
            original: USER,
            scalars: [None, None],
            prices: Default::default(),
            input_counts: [0; 2],
        },
        PriceInputs {
            cap_word: i64::MIN,
            perp_books: (0..n)
                .map(|asset| PerpBook {
                    asset,
                    ..Default::default()
                })
                .collect(),
            markets: vec![
                MarketInputs {
                    size_decimals: 6,
                    ..Default::default()
                };
                n
            ],
            ..Default::default()
        },
    )
}

fn decimal(n: u128) -> Decimal96 {
    Decimal96::new(false, 0, n).unwrap()
}

#[test]
fn oracle_commits_the_original_signer_and_blocks_the_next_early_update() {
    let mut gate = Admission {
        overrides: Overrides::Tree(&BTreeMap::from([(USER, ALIAS)])),
        aliases: empty_table(),
        restricted: &BTreeSet::new(),
        selector: &Default::default(),
        state: &mut state(),
        accounts: &mut Default::default(),
    };
    let (oracle, template, book) = example(1);
    let mut ctx = HandlerContext {
        now: Some(template.now),
        validators: BTreeSet::from([USER]),
        reference_oracle: oracle,
        ..Default::default()
    };
    let mut d = bytes(24);
    for at in [0x20, 0x40, 0x58, 0x70] {
        put(&mut d, at, 1);
    }
    let mut rows = [0; 96];
    for offset in (16..96).step_by(24) {
        put(&mut rows, offset, 1);
    }
    let b = d.len();
    let input = ActionView {
        strings: &[
            (b, b"0"),
            (b + 24, b"4"),
            (b + 48, b"0"),
            (b + 72, b"5"),
            (0x48, b"1"),
            (0x60, b"2"),
        ],
        rows: &rows,
        ..ActionView::inline(&d)
    };
    let mut run = |state: &HandlerContext| {
        gate.handle(input, USER, state, unexpected, |c| match c.arguments {
            HandlerArgs::ReferenceOracle(update) => update,
            _ => panic!(),
        })
    };
    let HandlerResult::Forwarded(update) = run(&ctx).unwrap() else {
        panic!()
    };
    let mut counts = BTreeMap::from([(USER, 7), (ALIAS, 20)]);
    let result = ctx
        .reference_oracle
        .apply(update, &book, &mut counts)
        .unwrap();
    assert_eq!(counts, BTreeMap::from([(USER, 5), (ALIAS, 20)]));
    assert!(result.warnings.is_empty());
    assert!(result.diagnostics.is_empty());
    for (key, value) in [
        (Key::UsdtUsdc, 1_000_000),
        (Key::Native, 2_000_000),
        (Key::Spot(0), 4),
        (Key::Mark(0), 4),
        (Key::ExternalPerp(0), 5),
    ] {
        let series = &ctx.reference_oracle.submissions[&key];
        assert_eq!(
            series.validators,
            BTreeMap::from([(USER, (template.now, value))])
        );
        assert_eq!(
            (series.period_ms, series.bucket, series.trailing_word),
            (3000, 10_512_000, 0)
        );
    }
    assert_eq!(run(&ctx), Err(Rejected(0x7c)));
}

#[test]
fn oracle_exclusion_then_replacement_removes_even_an_unusable_book() {
    let (mut oracle, mut update, mut book) = example(4);
    oracle.dex_index = 1;
    let base = 10_000;
    for row in &mut book.perp_books {
        row.asset += base;
    }
    book.perp_books[0].last = 7;
    book.perp_books[3].last = 7;
    book.excluded = BTreeSet::from([base, base + 1]);
    for key in base..base + 4 {
        update.prices[0].insert(key, decimal(40));
        update.prices[1].insert(key, decimal(90));
    }
    book.spot_books.insert(
        base,
        SpotBook {
            sides: [-205, 206],
            quote_wei_decimals: 2,
            base_size_decimals: 1,
        },
    );
    book.spot_books.insert(
        base + 2,
        SpotBook {
            sides: [0, -100],
            quote_wei_decimals: 0,
            base_size_decimals: 1,
        },
    );
    book.spot_books.insert(
        base + 3,
        SpotBook {
            sides: [i64::MIN, i64::MIN],
            quote_wei_decimals: 19,
            base_size_decimals: 0,
        },
    );
    book.suppress_missing = BTreeSet::from([base + 1]);
    let r = oracle.apply(update, &book, &mut BTreeMap::new()).unwrap();
    assert_eq!(
        r.warnings,
        ["Missing price, keeping old reference price asset=110002 oracle_kind=Spot",]
    );
    // The first midpoint floors to 205, then 20.5 rounds to even.
    for (key, price) in [
        (Key::Spot(base), 20),
        (Key::Spot(base + 3), 1),
        (Key::ExternalPerp(base + 2), 90),
        (Key::ExternalPerp(base + 3), 90),
        (Key::Mark(base), 13),
        (Key::Mark(base + 2), 45),
        (Key::Mark(base + 3), 7),
    ] {
        assert_eq!(oracle.submissions[&key].validators[&USER].1, price);
    }
    assert!(!oracle.submissions.contains_key(&Key::ExternalPerp(base)));
    assert!(!oracle.submissions.contains_key(&Key::Spot(base + 2)));
}

#[test]
fn oracle_invalid_quotes_are_warnings_in_map_order_before_missing_checks() {
    let (mut oracle, mut update, mut book) = example(2);
    update.prices[0].insert(1, Decimal96::new(false, 1, 5).unwrap());
    update.prices[0].insert(0, Decimal96::new(true, 0, 1).unwrap());
    update.prices[1].insert(0, decimal(u128::from(i64::MAX as u64)));
    update.prices[1].insert(1, Decimal96::new(false, 1, 15).unwrap());
    book.suppress_missing.insert(1);
    let r = oracle.apply(update, &book, &mut BTreeMap::new()).unwrap();
    assert_eq!(
        r.warnings,
        [
            "Invalid oracle price asset=0 error=Error converting float to price",
            "Invalid oracle price asset=1 error=Error converting float to price",
            "Invalid external perp price asset=0 error=Error converting float to price",
            "Missing price, keeping old reference price asset=0 oracle_kind=Spot",
            "Missing price, keeping old reference price asset=0 oracle_kind=Mark"
        ]
    );
    assert_eq!(oracle.submissions.len(), 1);
    assert_eq!(
        oracle.submissions[&Key::ExternalPerp(1)].validators[&USER].1,
        2
    );
}

#[test]
fn oracle_market_filter_reports_saturation_before_each_removed_lane() {
    let (mut oracle, mut update, mut book) = example(1);
    update.prices[0].insert(0, decimal(10));
    update.prices[1].insert(0, decimal(10));
    book.markets[0].size = i64::MAX;
    book.markets[0].book_total = 1;
    let r = oracle
        .apply(update, &book, &mut Default::default())
        .unwrap();
    assert_eq!(
        r.diagnostics,
        [Diagnostic::SumOverflow, Diagnostic::Cap].repeat(3)
    );
    let expected: Vec<_> = ["Spot", "Mark", "ExternalPerp"]
        .into_iter()
        .flat_map(|kind| {
            [
                format!("Asset open interest exceeded cap asset=0 kind={kind}, oi=0"),
                format!("Missing price, keeping old reference price asset=0 oracle_kind={kind}"),
            ]
        })
        .collect();
    assert_eq!(r.warnings, expected);
    assert!(oracle.submissions.is_empty());
    assert!(oracle.previous.contains_key(&USER));
}

#[test]
fn oracle_total_uses_previous_marks_and_truncates_before_the_strict_gate() {
    for (previous, clears) in [(9, false), (10, true), (u64::MAX, true)] {
        let (mut oracle, mut update, mut book) = example(2);
        book.cap_word = 1;
        book.total_cap = 2;
        book.suppress_missing.insert(1);
        book.perp_books[0].last = 18;
        book.markets[0].size = 2;
        book.markets[0].book_total = 5;
        book.markets[1].size = 1;
        book.markets[1].previous_mark = previous;
        update.prices[0].insert(0, decimal(2));
        let r = oracle
            .apply(update, &book, &mut Default::default())
            .unwrap();
        assert!(oracle.submissions.contains_key(&Key::Spot(0)));
        assert_eq!(oracle.submissions.contains_key(&Key::Mark(0)), !clears);
        let missing = "Missing price, keeping old reference price asset=0 oracle_kind=Mark";
        match previous {
            9=>assert!(r.warnings.is_empty()),
            10=>assert_eq!(r.warnings,["Total open interest exceeded 10x of total open interest cap: total_open_interest=0.00003 total_open_interest_cap=0.000002",missing]),
            _=>assert_eq!(r.warnings,[missing]),
        }
    }
}

#[test]
fn oracle_policy_or_invalid_inputs_leave_priors_and_cost_untouched() {
    let (mut oracle, mut update, mut book) = example(1);
    update.scalars[1] = Some(3);
    update.prices[0].insert(0, decimal(1));
    book.cap_word = 1;
    book.policy_word = i64::MIN + 1;
    let mut counts = BTreeMap::from([(USER, 41)]);
    assert_eq!(
        oracle.apply(update.clone(), &book, &mut counts),
        Err(Rejected(0x156))
    );
    book.spot_books.insert(
        0,
        SpotBook {
            sides: [-1, 1],
            quote_wei_decimals: 1,
            base_size_decimals: 2,
        },
    );
    assert_eq!(
        oracle.apply(update.clone(), &book, &mut counts),
        Err(InvalidReference(0x49))
    );
    book.spot_books.clear();
    book.cap_word = i64::MIN;
    book.markets[0].size_decimals = 7;
    assert_eq!(
        oracle.apply(update.clone(), &book, &mut counts),
        Err(InvalidReference(0x1d))
    );
    book.markets[0].size_decimals = 6;
    book.markets[0].book_total = -1;
    assert_eq!(
        oracle.apply(update.clone(), &book, &mut counts),
        Err(InvalidReference(0x118))
    );
    assert_eq!(counts[&USER], 41);
    assert!(oracle.submissions.is_empty() && oracle.previous.is_empty());
    book.markets[0].book_total = 0;
    book.total_cap = -1;
    book.cap_word = 0;
    book.policy_word = 0;
    assert_eq!(
        oracle.apply(update.clone(), &book, &mut counts),
        Err(InvalidReference(0x478))
    );
    assert!(oracle.submissions.is_empty() && oracle.previous.is_empty());
    book.cap_word = i64::MIN;
    book.policy_word = i64::MIN + 1;
    oracle.apply(update, &book, &mut counts).unwrap();
    assert_eq!(counts[&USER], 39);
}

#[test]
fn oracle_replaces_only_touched_keys_and_preserves_the_series_origin() {
    let (mut oracle, mut update, book) = example(0);
    update.now = Moment::new(719_529, 2, 999_999_999).unwrap();
    let initial = update.now;
    let mut counts = BTreeMap::from([(USER, 41)]);
    for (who, value, seconds) in [(USER, 1, 2), (OTHER, 2, 3), (USER, 3, 6)] {
        update.original = who;
        update.now = Moment::new(719_529, seconds, 999_999_999).unwrap();
        update.scalars = [Some(value), if value == 1 { Some(8) } else { None }];
        oracle.apply(update.clone(), &book, &mut counts).unwrap();
    }
    let series = &oracle.submissions[&Key::UsdtUsdc];
    assert_eq!(series.bucket, 10_540_800);
    assert_eq!(series.validators[&USER], (update.now, 3));
    assert_eq!(series.validators[&OTHER].1, 2);
    assert_eq!(
        oracle.submissions[&Key::Native].validators[&USER],
        (initial, 8)
    );
    assert_eq!(counts, BTreeMap::from([(USER, 37)]));
}

fn average(value: f64, window: f64, samples: u64) -> MarkAverage {
    MarkAverage {
        numerator: value,
        denominator: 1.,
        window,
        samples,
        last: None,
    }
}

fn mark(update: Update, inputs: &PriceInputs) -> Option<u64> {
    let mut context = ReferenceContext {
        names: vec![Vec::new(); inputs.markets.len()],
        ..Default::default()
    };
    context
        .apply(update, inputs, &mut Default::default())
        .unwrap();
    context
        .submissions
        .get(&Key::Mark(0))
        .map(|s| s.validators[&USER].1)
}

#[test]
fn premium_requires_fresh_oracle_and_matching_book_vector() {
    let (_, mut u, mut inputs) = example(2);
    u.now = Moment::new(719_166, 10, 500_000_000).unwrap();
    u.prices[0].insert(0, decimal(100));
    u.prices[1].insert(0, decimal(10));
    inputs.perp_books[0].sides = [-150, 151];
    inputs.markets[0].premium = Some(average(0., 1., 0));
    let before = inputs.markets[0].premium;
    for (nanos, expected) in [(499_999_999, 100), (500_000_000, 150), (500_000_001, 150)] {
        let stamp = Moment::new(719_165, 86_390, nanos).unwrap();
        inputs.markets[0].previous_oracle = Some((stamp, 100));
        assert_eq!(mark(u.clone(), &inputs), Some(expected));
        assert_eq!(inputs.markets[0].premium, before);
    }
    inputs.perp_books[1].asset = 7;
    assert_eq!(mark(u.clone(), &inputs), Some(100));
    inputs.perp_books.pop();
    assert_eq!(mark(u.clone(), &inputs), Some(100));
    inputs.perp_books[0].sides = [0, 150];
    inputs.perp_books[0].last = 150;
    inputs.perp_books.push(PerpBook {
        asset: 1,
        ..Default::default()
    });
    assert_eq!(mark(u, &inputs), Some(100));
}

#[test]
fn premium_checks_warmth_ratio_and_rounding_before_median() {
    let (_, mut u, mut inputs) = example(1);
    u.prices[0].insert(0, decimal(5));
    u.prices[1].insert(0, decimal(1));
    inputs.perp_books[0].last = 30;
    for (ratio, samples, expected) in [
        (0.5, 119, 5),
        (0.5, 120, 8),
        (-0.5, 120, 3),
        (-2., 120, 1),
        (2., u64::MAX, 10),
        (f64::INFINITY, 120, 5),
        (f64::NAN, 120, 5),
    ] {
        inputs.markets[0].premium = Some(average(ratio, 120., samples));
        assert_eq!(mark(u.clone(), &inputs), Some(expected));
    }
    for (denominator, expected) in [(1e-15, 8), (9e-16, 5), (f64::INFINITY, 5)] {
        inputs.markets[0].premium = Some(MarkAverage {
            denominator,
            ..average(5e-16, 120., 120)
        });
        assert_eq!(mark(u.clone(), &inputs), Some(expected));
    }
    inputs.suppress_missing.insert(0);
    assert_eq!(mark(u, &inputs), None);
}

#[test]
fn premium_sample_expires_strictly_after_window_and_clamps_before_weighting() {
    let (_, mut u, mut inputs) = example(1);
    u.prices[0].insert(0, decimal(100));
    u.prices[1].insert(0, decimal(1));
    u.now = Moment::new(719_166, 4, 0).unwrap();
    inputs.markets[0].previous_oracle = Some((u.now, 100));
    inputs.perp_books[0].sides = [-500, 501];
    // The raw ratio is four. Clamp it to one before weighting it against
    // the old zero sample. The old denominator decays to one half.
    for (sec, nanos, expected) in [
        (1, 999_999_999, 100),
        (2, 0, 180),
        (3, 500_000_000, 150),
        (4, 0, 100),
        (4, 1, 100),
    ] {
        inputs.markets[0].premium = Some(MarkAverage {
            last: Moment::new(719_166, sec, nanos),
            ..average(0., 2., 1)
        });
        assert_eq!(mark(u.clone(), &inputs), Some(expected));
    }
}

#[test]
fn mark_uses_both_medians_and_keeps_zero_last_in_the_book() {
    let (_, mut u, mut inputs) = example(1);
    inputs.perp_books[0].last = 100;
    assert_eq!(mark(u.clone(), &inputs), None);
    u.prices[1].insert(0, decimal(1));
    for (sides, last, expected) in [
        ([0, 0], 0, None),
        ([-1, 0], 0, None),
        ([0, 0], 12, Some(6)),
        ([-20, 0], 0, Some(5)),
        ([-20, 21], 0, Some(10)),
        ([-20, 30], 25, Some(13)),
        ([i64::MIN, i64::MIN], u64::MAX, Some(1 << 62)),
    ] {
        inputs.perp_books[0] = PerpBook {
            asset: 0,
            sides,
            last,
        };
        assert_eq!(mark(u.clone(), &inputs), expected);
    }
    inputs.perp_books.clear();
    let mut context = example(1).0;
    assert_eq!(
        context.apply(u, &inputs, &mut Default::default()),
        Err(InvalidReference(0x10))
    );
    assert!(context.previous.is_empty() && context.submissions.is_empty());
}

#[test]
fn book_average_breaks_two_way_ties_only_and_scales_back_to_integer_prices() {
    let (_, mut u, mut inputs) = example(1);
    inputs.markets[0].size_decimals = 5;
    inputs.perp_books[0].last = 100;
    u.prices[1].insert(0, decimal(20));
    // Two prices 100 and 200 average to 150. One new sample at 10.0
    // and half the old weight at 16.0 give 12.0 (120 ticks).
    for (old, samples, expected) in [
        (16., 0, 150),
        (16., 1, 120),
        (16., u64::MAX, 120),
        (-50., 2, 150),
        (f64::INFINITY, 2, 150),
        (f64::MAX, 2, 150),
    ] {
        inputs.markets[0].book_average = Some(average(old, 2., samples));
        let before = inputs.markets[0].book_average;
        assert_eq!(mark(u.clone(), &inputs), Some(expected));
        assert_eq!(inputs.markets[0].book_average, before);
    }
    inputs.markets[0].book_average = Some(average(16., 2., 1));
    u.prices[0].insert(0, decimal(17));
    assert_eq!(mark(u.clone(), &inputs), Some(170));
    u.prices[1].clear();
    assert_eq!(mark(u, &inputs), Some(120));
}
