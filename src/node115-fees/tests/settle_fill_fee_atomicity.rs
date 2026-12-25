use node115_assets::qtys::{OverflowKind, RecordingOverflowSink};
use node115_fees::credit::{
    FeeCell, FeeDistributionRecord, FeeLedger, FeeScaleError, settle_fill_fee,
};

#[test]
fn scale_error_keeps_the_earlier_credit_but_skips_distribution() {
    // RE-004-i3913-pair23-A-perp-volume, results.json / atomicity_cases.
    // #115 credits at 0x4489b71 before checking gross at 0x46a6876.
    let user = [0x11; 20];
    let bad_rec = FeeDistributionRecord {
        gross: u64::MAX / 100 + 1,
        ..Default::default()
    };

    for tag in [0, 1, 2] {
        for seeded in [false, true] {
            let mut ledger = FeeLedger::default();
            if seeded {
                ledger.primary_cells.insert(
                    (user, 0),
                    FeeCell {
                        extra_credit: u64::MAX,
                        ..Default::default()
                    },
                );
            }
            let mut expected = ledger.clone();
            let mut sink = RecordingOverflowSink::default();
            let result = settle_fill_fee(&mut ledger, user, 0, tag, 500, &bad_rec, &mut sink);
            if tag == 2 {
                assert_eq!(result, Ok(false));
            } else {
                assert_eq!(result, Err(FeeScaleError::GrossOverflow));
                if !seeded {
                    expected.primary_cells.insert(
                        (user, 0),
                        FeeCell {
                            extra_credit: 500,
                            ..Default::default()
                        },
                    );
                }
            }
            assert_eq!(ledger, expected, "tag {tag}, seeded {seeded}");
            if seeded && tag != 2 {
                assert_eq!(sink.events, [OverflowKind::UnsignedAdd]);
            } else {
                assert!(sink.events.is_empty());
            }
        }
    }
}
