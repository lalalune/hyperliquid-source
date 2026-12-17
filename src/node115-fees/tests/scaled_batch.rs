use node115_assets::qtys::{OverflowKind, RecordingOverflowSink};
use node115_fees::{RawVlm, ScaledVlm, UserVolumeTotals, fold_users_scaled_volume};

fn row(scaled: u64, raw: u64) -> UserVolumeTotals {
    UserVolumeTotals {
        scaled: ScaledVlm(scaled),
        raw: RawVlm(raw),
    }
}

#[test]
fn scaled_batch_return_and_carries() {
    let max = u64::MAX;
    // Initial RSI, per-DEX and spot inputs, expected RAX and report count.
    for (seed, perps, spot, expected, reports) in [
        (7, vec![], row(12, 88), 19, 0),
        (1, vec![row(2, 9), row(4, 8)], row(8, 7), 15, 0),
        (max - 2, vec![row(2, 0)], row(0, 0), max, 0),
        (max - 2, vec![row(2, 0)], row(1, 0), max, 1),
        (0, vec![row(3, max)], row(4, 1), 7, 1),
        (1, vec![row(max, max), row(1, 1)], row(1, 1), max, 5),
    ] {
        let mut sink = RecordingOverflowSink::default();
        let result =
            fold_users_scaled_volume(ScaledVlm(seed), [(perps.as_slice(), spot)], &mut sink);
        assert_eq!(result.0, expected);
        assert_eq!(sink.events, vec![OverflowKind::UnsignedAdd; reports]);
    }
    let mut sink = RecordingOverflowSink::default();
    let empty = fold_users_scaled_volume(ScaledVlm(42), [], &mut sink);
    assert_eq!(empty.0, 42);
    let repeated = fold_users_scaled_volume(
        ScaledVlm(max),
        [(&[][..], row(1, 0)), (&[][..], row(2, 0))],
        &mut sink,
    );
    assert_eq!(repeated.0, max);
    assert_eq!(sink.events, vec![OverflowKind::UnsignedAdd; 2]);
}
