use action_dispatch::{
    reference_oracle::{
        MarkAverage, MarketInputs, PerpBook, PriceInputs, ReferenceContext,
        ReferenceKey as Key, Update,
    },
    set_referrer::Moment,
};
use l1_shared::decimal_scaler::Decimal96;
use std::collections::BTreeMap;

fn decimal(n: u128) -> Decimal96 {
    Decimal96::new(false, 0, n).unwrap()
}

fn setup_mark_case(premium: MarkAverage) -> (ReferenceContext, Update, PriceInputs) {
    let now = Moment::new(719_166, 0, 0).unwrap();
    let context = ReferenceContext {
        names: vec![b"0".to_vec()],
        ..Default::default()
    };
    let mut update = Update {
        now,
        original: [1; 20],
        scalars: [None, None],
        prices: Default::default(),
        input_counts: [0; 2],
    };
    update.prices[0].insert(0, decimal(100));
    update.prices[1].insert(0, decimal(10));

    let inputs = PriceInputs {
        cap_word: i64::MIN,
        perp_books: vec![PerpBook {
            asset: 0,
            sides: [0, 0],
            last: 200,
        }],
        markets: vec![MarketInputs {
            size_decimals: 6,
            previous_oracle: None,
            premium: Some(premium),
            ..Default::default()
        }],
        ..Default::default()
    };
    (context, update, inputs)
}

#[test]
fn non_finite_or_non_positive_window_never_bypasses_warmth_gate() {
    for bad_window in [f64::NAN, 0.0, -5.0, f64::INFINITY, f64::NEG_INFINITY] {
        let (mut context, update, inputs) = setup_mark_case(MarkAverage {
            numerator: 0.5,
            denominator: 1.0,
            window: bad_window,
            samples: 0,
            last: None,
        });
        let mut counts = BTreeMap::new();
        let report = context.apply(update, &inputs, &mut counts).unwrap();
        let mark = context.submissions[&Key::Mark(0)].validators[&[1; 20]].1;
        assert_eq!(
            mark, 100,
            "unwarmed MarkAverage with invalid window {bad_window:?} must not shift adjusted spot (100 -> 150)"
        );
        assert!(report.diagnostics.is_empty());
    }
}

#[test]
fn zero_or_nan_window_resets_cleanly_in_sample_without_div_by_zero_or_nan() {
    let now = Moment::new(719_166, 0, 0).unwrap();
    for bad_window in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        let (mut context, update, mut inputs) = setup_mark_case(MarkAverage {
            numerator: 0.5,
            denominator: 1.0,
            window: bad_window,
            samples: 0,
            last: Some(now),
        });
        // Give valid sides so sample() actually runs on the premium EMA.
        inputs.perp_books[0].sides = [-100, 100];
        let mut counts = BTreeMap::new();
        context.apply(update, &inputs, &mut counts).unwrap();
        let mark = context.submissions[&Key::Mark(0)].validators[&[1; 20]].1;
        assert_eq!(
            mark, 100,
            "sampling with invalid window {bad_window:?} must reset rather than emit a corrupt premium"
        );
    }
}
