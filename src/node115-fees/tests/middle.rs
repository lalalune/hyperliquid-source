use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::{
    ScaledVlm, UserVolumeTotals,
    solvency::check_tag_four_volume_gate,
    vlm::{VolumeBatches, VolumeIndex},
};

fn row(count: u64) -> [u8; 56] {
    let mut row = [0xcc; 56];
    row[8..16].copy_from_slice(&0x123456789abcdef0u64.to_le_bytes());
    row[16..24].copy_from_slice(&count.to_le_bytes());
    row[32..52].fill(7);
    row
}

#[test]
fn middle_gate() {
    let mut batch = [[0xaa; 64]; 3];
    for (entry, id) in batch.iter_mut().zip([3, 5, 11]) {
        entry[24..44].fill(id);
    }
    for count in 0..=3 {
        for mode in 0..=23 {
            let mut rows = vec![row(count)];
            match mode {
                0 => rows.clear(),
                1..=20 => rows[0][31 + mode] ^= 1,
                21 => (),
                _ => {
                    rows.insert(0, row(0));
                    rows[0][51] ^= 1;
                    if mode == 23 {
                        rows[1][32] ^= 1;
                    }
                }
            }
            let table = VolumeBatches {
                rows: &rows,
                index: VolumeIndex {
                    controls: &[
                        0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
                    ],
                    buckets: &[0, 1, 0, 0],
                },
            };
            let mut hashes = 0;
            let mut reads = 0;
            let middle = table.middle(
                &[7; 20],
                |key| {
                    assert_eq!(*key, [7; 20]);
                    hashes += 1;
                    0
                },
                |token| {
                    assert_eq!(token, 0x123456789abcdef0);
                    reads += 1;
                    &batch
                },
            );
            let mut seen = 0u64;
            let gate = check_tag_four_volume_gate(
                [7; 20],
                middle,
                |key| {
                    assert_eq!(key, [key[0]; 20]);
                    seen = seen * 100 + u64::from(key[0]);
                    (
                        &[],
                        UserVolumeTotals {
                            scaled: ScaledVlm(key[0].into()),
                            ..Default::default()
                        },
                    )
                },
                (0, 0),
                (ScaledVlm(15), 1),
                &mut RecordingOverflowSink::default(),
            );
            let hit = matches!(mode, 21 | 22);
            assert_eq!(hashes, i32::from(mode >= 22));
            assert_eq!(reads, i32::from(hit && count > 0));
            assert_eq!(gate.is_ok(), hit && count >= 2);
            let code = gate.err().map_or(0, |e| e.code);
            println!("batch {mode} {count} {hashes} {reads} {seen} {code}");
        }
    }
}

#[test]
#[should_panic(expected = "range end index")]
fn truncated_batch() {
    VolumeBatches {
        rows: &[row(2)],
        index: VolumeIndex {
            controls: &[],
            buckets: &[],
        },
    }
    .middle(&[7; 20], |_| unreachable!(), |_| &[[0; 64]]);
}
