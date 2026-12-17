use node115_assets::qtys::{OverflowKind, RecordingOverflowSink};
use node115_fees::{ScaledVlm, UserVolumeTotals, solvency::check_tag_four_volume_gate};

#[test]
fn tag_four_thresholds() {
    for volume in [12u64, 13, 14, 1 << 63, u64::MAX] {
        for floor in [13u64, (1 << 53) + 3, (1 << 63) + 1, u64::MAX] {
            for (base, delta, signed_floor) in [
                (5, -7, -1),
                (5, -6, -1),
                (5, -5, -1),
                (0, 0, i64::MAX),
                (i64::MAX, 1, i64::MAX),
                (0, i64::MIN, i64::MIN + 1),
            ] {
                let mut seen = Vec::new();
                let mut sink = RecordingOverflowSink::default();
                let result = check_tag_four_volume_gate(
                    [1; 20],
                    &[[2; 64]],
                    |key| {
                        seen.push(key[0]);
                        let v = if key[0] == 1 { 10 } else { volume - 10 };
                        (
                            &[],
                            UserVolumeTotals {
                                scaled: ScaledVlm(v),
                                ..Default::default()
                            },
                        )
                    },
                    (base, delta),
                    (ScaledVlm(floor), signed_floor),
                    &mut sink,
                );
                assert_eq!(seen, [1, 2]);
                if base == i64::MAX {
                    assert_eq!(sink.events, [OverflowKind::SignedAdd]);
                } else {
                    assert!(sink.events.is_empty());
                }
                if floor == 13 && delta == -7 {
                    assert_eq!(result.is_ok(), volume >= 13);
                }
                let payload = match result {
                    Ok(()) => "pass".to_owned(),
                    Err(e) => format!(
                        "{:x} {:016x} {:016x}",
                        e.code,
                        e.volume_threshold.to_bits(),
                        e.signed_threshold.to_bits()
                    ),
                };
                println!(
                    "case {volume} {floor} {base} {delta} {signed_floor} {payload} {}",
                    sink.events.len()
                );
            }
        }
    }
}
