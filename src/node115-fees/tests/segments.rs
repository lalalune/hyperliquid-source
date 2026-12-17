use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::vlm::{ScaledVlm, UserVolumeTotals, VolumeSegments, fold_volume_segments};

fn record(id: u8) -> [u8; 64] {
    let mut row = [0xcc; 64];
    row[24..44].fill(id);
    row[43] = !id;
    row
}

#[test]
fn dispatch() {
    let first = [record(2), record(3)];
    let middle = [record(4)];
    let last = [record(3), record(5)];
    for leading_tag in [0, 1, 2] {
        for range_tag in [0, 1, 2, 0x1_0000_0001, 0x1_0000_0002] {
            for mask in 0..8 {
                let segments = VolumeSegments {
                    leading_tag,
                    leading: record(1)[24..44].try_into().unwrap(),
                    range_tag,
                    first: if mask & 1 != 0 { &first } else { &[] },
                    middle: if mask & 2 != 0 { &middle } else { &[] },
                    last: if mask & 4 != 0 { &last } else { &[] },
                };
                let mut sink = RecordingOverflowSink::default();
                let mut ids = Vec::new();
                let result = fold_volume_segments(
                    ScaledVlm(u64::MAX - 4),
                    &segments,
                    |key| {
                        assert_eq!(key, record(key[0])[24..44]);
                        ids.push(key[0]);
                        (
                            &[],
                            UserVolumeTotals {
                                scaled: ScaledVlm(key[0].into()),
                                ..Default::default()
                            },
                        )
                    },
                    &mut sink,
                );
                if range_tag == 2 {
                    assert_eq!(ids.len(), usize::from(leading_tag == 1));
                }
                if leading_tag == 1 && range_tag == 1 && mask == 7 {
                    assert_eq!(ids, [1, 2, 3, 4, 3, 5]);
                    assert_eq!((result.0, sink.events.len()), (u64::MAX, 4));
                }
                println!(
                    "trace {leading_tag} {range_tag} {mask} {:?} {} {}",
                    ids,
                    result.0,
                    sink.events.len()
                );
            }
        }
    }
}
