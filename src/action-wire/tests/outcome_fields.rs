use action_wire::user::{
    nested::UserOutcome::*,
    outcome::{OutcomeFieldError, OutcomeKey},
};
use l1_shared::decimal_scaler::{
    scale_decimal_to_u64, Decimal96, ScalerMode, TAG_F64_PARSE_REFUSED,
};
use std::cell::RefCell;

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-i3912-user-outcome-fields/fields.tsv");

#[test]
fn three_native_handlers_agree_on_amount_and_key_order() {
    // Decimal fixtures isolate the native parser boundary. The reconstructed
    // scaler runs on every successful parse, including the two range limits.
    let amounts = [
        None,
        Some(""),
        Some("0"),
        Some("1"),
        Some("0.99999"),
        Some("1.00001"),
        Some("0.000001"),
        Some("-1"),
        Some("92233720368547"),
        Some("92233720368548"),
        Some(&format!("{}10", "0".repeat(98))),
        Some(&format!("{}10", "0".repeat(99))),
        Some(&format!("{}π", "0".repeat(98))),
        Some(&format!("{}π", "0".repeat(99))),
    ];
    let mut cases = 0;
    for line in CASES.lines().skip(1) {
        let cols: Vec<_> = line.split('\t').collect();
        let field = |n: usize| cols[n].parse::<usize>().unwrap();
        let amount = amounts[field(1)];
        let (outcome, question) = if field(2) == 0 {
            (0, u64::MAX)
        } else {
            (u64::MAX, 0)
        };
        let action = match field(0) {
            0 => SplitOutcome {
                outcome,
                amount: amount.unwrap(),
            },
            1 => MergeOutcome { outcome, amount },
            2 => MergeQuestion { question, amount },
            3 => NegateOutcome {
                question,
                outcome,
                amount: amount.unwrap(),
            },
            _ => unreachable!(),
        };
        let trace = RefCell::new(String::new());
        let result = action.check_fields(
            |text, mode, digits| {
                assert_eq!(Some(text), amount);
                trace.borrow_mut().push('P');
                let (negative, scale, mantissa) = match text {
                    "" => return Err(TAG_F64_PARSE_REFUSED),
                    s if s.ends_with('π') => return Err(TAG_F64_PARSE_REFUSED),
                    "0.99999" => (false, 5, 99999),
                    "1.00001" => (false, 5, 100001),
                    "0.000001" => (false, 6, 1),
                    "-1" => (true, 0, 1),
                    _ => (false, 0, text.parse().unwrap()),
                };
                assert_eq!((mode, digits), (ScalerMode::Exact, 5));
                trace.borrow_mut().push('S');
                scale_decimal_to_u64(
                    Decimal96::new(negative, scale, mantissa).unwrap(),
                    mode,
                    digits,
                )
                .map(|scaled| scaled.value)
            },
            |key| {
                let (letter, bit) = match key {
                    OutcomeKey::Outcome(id) => {
                        assert_eq!(id, outcome);
                        ('O', 1)
                    }
                    OutcomeKey::Question(id) => {
                        assert_eq!(id, question);
                        ('Q', 2)
                    }
                };
                trace.borrow_mut().push(letter);
                field(3) != 0 && field(4) & bit != 0
            },
        );
        if let Err(OutcomeFieldError::TooLong(text)) = result {
            assert!(std::ptr::eq(text, amount.unwrap()));
        }
        let status = result.map_or_else(|e| e.tag().to_string(), |_| "next".into());
        assert_eq!(status, cols[5], "{line}");
        let trace = trace.into_inner();
        assert_eq!(
            if trace.is_empty() {
                "-"
            } else {
                trace.as_str()
            },
            cols[6],
            "{line}"
        );
        cases += 1;
    }
    assert_eq!(cases, 972);
}
