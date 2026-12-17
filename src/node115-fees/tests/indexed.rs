use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::vlm::{
    RawVlm, ScaledVlm, UserVolumeTotals, VolumeTable, fold_indexed_user_volume,
};

const KEY: [u8; 20] = [0x5a; 20];

fn totals(scaled: u64, raw: u64) -> UserVolumeTotals {
    UserVolumeTotals {
        scaled: ScaledVlm(scaled),
        raw: RawVlm(raw),
    }
}

fn row<const N: usize>(id: u8) -> [u8; N] {
    let mut bytes = std::array::from_fn(|i| (i as u8).wrapping_add(id));
    let key = N - 24;
    bytes[key..key + 20].copy_from_slice(&KEY);
    bytes
}

#[test]
fn singleton_keys() {
    for i in 0..=20 {
        let mut key = KEY;
        if i < 20 {
            key[i] ^= 1;
        }
        let mut sink = RecordingOverflowSink::default();
        let value = fold_indexed_user_volume(
            ScaledVlm(7),
            &key,
            &[&[row(1)]],
            &[row(2)],
            (totals(3, 0), totals(5, 0)),
            |_, _| panic!("unexpected probe"),
            &mut sink,
        );
        if i < 20 {
            assert_eq!(value.0, 15);
        } else {
            assert_ne!(value.0, 15);
        }
        println!("single {i} {} {}", value.0, sink.events.len());
    }
}

#[test]
fn indexed_and_empty() {
    for index in [None, Some(0), Some(1)] {
        let mut seen = Vec::new();
        let mut sink = RecordingOverflowSink::default();
        let value = fold_indexed_user_volume(
            ScaledVlm(7),
            &KEY,
            &[&[], &[row(1), row(3)]],
            &[row(2), row(4)],
            (totals(3, u64::MAX), totals(5, 1)),
            |table, key| {
                assert_eq!(key, &KEY);
                seen.push(table);
                index
            },
            &mut sink,
        );
        assert_eq!(seen, [VolumeTable::Perp(1), VolumeTable::Spot]);
        assert_eq!(sink.events.len(), 2);
        if index.is_none() {
            assert_eq!(value.0, 18);
        }
        println!("probe {index:?} {} {}", value.0, sink.events.len());
    }
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn invalid_perp_bucket() {
    fold_indexed_user_volume(
        ScaledVlm(0),
        &KEY,
        &[&[row(1), row(2)]],
        &[],
        (totals(0, 0), totals(0, 0)),
        |_, _| Some(2),
        &mut RecordingOverflowSink::default(),
    );
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn invalid_spot_bucket() {
    fold_indexed_user_volume(
        ScaledVlm(0),
        &KEY,
        &[],
        &[row(1), row(2)],
        (totals(0, 0), totals(0, 0)),
        |_, _| Some(usize::MAX),
        &mut RecordingOverflowSink::default(),
    );
}

#[test]
fn raw_headroom() {
    for extra in 0..=1u64 {
        let mut perp = row::<152>(1);
        let mut spot = row::<112>(2);
        perp[88..96].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
        spot[72..80].copy_from_slice(&(1 + extra).to_le_bytes());
        let mut sink = RecordingOverflowSink::default();
        let value = fold_indexed_user_volume(
            ScaledVlm(7),
            &KEY,
            &[&[perp]],
            &[spot],
            (totals(0, 0), totals(0, 0)),
            |_, _| unreachable!(),
            &mut sink,
        );
        assert_eq!(sink.events.len(), extra as usize);
        println!("raw {extra} {} {}", value.0, sink.events.len());
    }
}
