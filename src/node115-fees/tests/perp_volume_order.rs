//! Interpreted #115 0x44896f0, including all five checked multiplications.
use node115_assets::qtys::{OverflowKind, RecordingOverflowSink};
use node115_fees::{FeeCell, FeeDistributionRecord, FeeLedger, settle_fill_fee};

const CASES: &str =
    include_str!("../../../research/work-items/RE-004-i3913-pair23-A-perp-volume/vectors.tsv");

fn words<const N: usize>(field: &str) -> [u64; N] {
    field
        .split(',')
        .map(|v| v.parse().unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

#[test]
fn extra_credit_precedes_every_scaler_failure() {
    let mut errors = Vec::new();
    let mut count = 0;
    for row in CASES.lines().filter(|line| line.starts_with("first_")) {
        let fields: Vec<_> = row.split('\t').collect();
        let [gross, rebate, primary, secondary, protocol] = words(fields[6]);
        let mut ledger = FeeLedger::default();
        let user = [0x16; 20];
        let key = (user, 0);
        let initial = FeeCell {
            extra_credit: fields[7].parse().unwrap(),
            credit: 12,
            primary_paid: 14,
            net_fee: 15,
            protocol_fee: 16,
        };
        ledger.primary_cells.insert(key, initial);
        let record = FeeDistributionRecord {
            primary: Some(([7; 20], primary)),
            secondary: Some((vec![], secondary, [9; 20])),
            gross,
            rebate,
            protocol,
        };
        let mut sink = RecordingOverflowSink::default();
        let error =
            settle_fill_fee(&mut ledger, user, 0, 1, 925_925, &record, &mut sink).unwrap_err();
        assert_eq!(format!("{error:?}"), fields[9]);
        let expected = words::<6>(fields[10])[0];
        let actual = ledger.primary_cells[&key];
        if actual
            != (FeeCell {
                extra_credit: expected,
                ..initial
            })
            || sink.events != vec![OverflowKind::UnsignedAdd; fields[13].parse().unwrap()]
        {
            errors.push((
                fields[0],
                actual.extra_credit,
                expected,
                sink.events.len(),
                fields[13],
            ));
        }
        assert_eq!(
            (ledger.primary_cells.len(), ledger.secondary_credits.len()),
            (1, 0)
        );
        count += 1;
    }
    assert_eq!(count, 5);
    assert!(
        errors.is_empty(),
        "case, extra actual/target, reports actual/target: {errors:?}"
    );
}
