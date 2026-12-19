use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::credit::{
    FeeCell, FeeDistributionRecord, FeeLedger, FeeScaleError, settle_fill_fee,
};

#[test]
fn settle_fill_fee_leaves_ledger_and_sink_unchanged_on_scale_error() {
    let user = [0x11; 20];
    let bad_rec = FeeDistributionRecord {
        gross: u64::MAX / 100 + 1,
        ..Default::default()
    };

    // Case 1: empty ledger must remain untouched on scale error.
    let mut ledger = FeeLedger::default();
    let before = ledger.clone();
    let mut sink = RecordingOverflowSink::default();
    assert_eq!(
        settle_fill_fee(&mut ledger, user, 0, 1, 500, &bad_rec, &mut sink),
        Err(FeeScaleError::GrossOverflow)
    );
    assert_eq!(ledger, before);
    assert!(sink.events.is_empty());

    // Case 2: pre-seeded saturating cell must not emit a spurious overflow event on scale error.
    let mut seeded = FeeLedger::default();
    seeded.primary_cells.insert(
        (user, 0),
        FeeCell {
            extra_credit: u64::MAX,
            ..Default::default()
        },
    );
    let seeded_before = seeded.clone();
    let mut seeded_sink = RecordingOverflowSink::default();
    assert_eq!(
        settle_fill_fee(&mut seeded, user, 0, 1, 500, &bad_rec, &mut seeded_sink),
        Err(FeeScaleError::GrossOverflow)
    );
    assert_eq!(seeded, seeded_before);
    assert!(seeded_sink.events.is_empty());
}
