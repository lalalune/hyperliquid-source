use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::vlm::{ScaledVlm, VolumeMap, VolumeSegments};

// Zero-seed vectors 288, 128 and 287 from the decoded table hash.
const HASHES: [u64; 3] = [0x24de1cc795c400b0, 0x0fdd71ea6c55b36e, 0xde2e9aa62f57c88b];

fn record(id: u8) -> [u8; 64] {
    let mut row = [0xcc; 64];
    row[24..44].fill(0);
    match id {
        0 => (),
        1 => row[24] = 1,
        2 => row[43] = 128,
        _ => row[25] = 2,
    }
    row
}

fn rows<const N: usize>(offset: usize, factor: u64) -> [[u8; N]; 3] {
    std::array::from_fn(|id| {
        let mut row = [0xcc; N];
        row[N - 24..N - 4].copy_from_slice(&record(id as u8)[24..44]);
        row[offset..offset + 8].copy_from_slice(&(factor << id).to_le_bytes());
        row[offset + 8..offset + 16].copy_from_slice(&[255; 8]);
        row
    })
}

#[test]
fn shared() {
    let mut header = [0; 72];
    header[16] = 3;
    header[32] = 31;
    let mut data = [255; 304];
    for (id, hash) in HASHES.into_iter().enumerate() {
        let slot = hash as usize & 31;
        data[256 + slot] = (hash >> 57) as u8;
        let at = 248 - slot * 8;
        data[at..at + 8].copy_from_slice(&id.to_le_bytes());
    }
    data.copy_within(256..272, 288);
    let a = rows(80, 1);
    let b = rows(80, 10);
    let spot = VolumeMap::<112> {
        header: &header,
        rows: &rows(64, 100),
        index_storage: &data,
    };
    let perps = [&a, &b].map(|rows| VolumeMap {
        header: &header,
        rows,
        index_storage: &data,
    });
    let first = [record(1), record(2)];
    let middle = [record(0), record(2), record(3)];
    let last = [record(2), record(3)];
    for leading_tag in 0..3 {
        for range_tag in [0, 1, 2, 0x100000001, 0x100000002] {
            for mask in 0..8 {
                let segments = VolumeSegments {
                    leading_tag,
                    leading: [0; 20],
                    range_tag,
                    first: if mask & 1 != 0 { &first } else { &[] },
                    middle: if mask & 2 != 0 { &middle } else { &[] },
                    last: if mask & 4 != 0 { &last } else { &[] },
                };
                for n in 0..=2 {
                    for seed in [0, u64::MAX - 777, u64::MAX] {
                        let mut sink = RecordingOverflowSink::default();
                        let v = segments.fold_maps(ScaledVlm(seed), &perps[..n], &spot, &mut sink);
                        if (leading_tag, range_tag, mask, n, seed) == (1, 1, 7, 2, 0) {
                            assert_eq!((v.0, sink.events.len()), (1776, 12));
                        }
                        println!(
                            "shared {leading_tag} {range_tag} {mask} {n} {seed} {} {}",
                            v.0,
                            sink.events.len()
                        );
                    }
                }
            }
        }
    }
}
