use node115_assets::qtys::{OverflowKind, OverflowSink};
use node115_fees::{
    ScaledVlm,
    solvency::{TagFourFailure, TagFourTables},
    vlm::{SpotQuote, VolumeMap},
};
use std::cell::RefCell;

#[derive(Default)]
struct Reports(usize);
impl OverflowSink for Reports {
    fn report(&mut self, k: OverflowKind) {
        assert_eq!(k, OverflowKind::UnsignedAdd);
        self.0 += 1;
    }
}

fn row(cap: u64, head: u64, n: u64) -> [u8; 112] {
    let mut row = [0; 112];
    for (i, v) in [cap, 123, head, n].into_iter().enumerate() {
        row[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    row[64] = 7;
    row
}
fn map(rows: &[[u8; 112]]) -> VolumeMap<'_, 112> {
    const ONE: [u8; 72] = {
        let mut h = [0; 72];
        h[16] = 1;
        h
    };
    VolumeMap {
        header: &ONE,
        rows,
        index_storage: &[],
    }
}

#[test]
fn vectors() {
    for amount in [
        0,
        99,
        100,
        101,
        9999999999999999,
        10000000000000000,
        10000000000000001,
        i64::MAX as u64,
        u64::MAX,
    ] {
        let physical = std::array::from_fn::<_, 7, _>(|i| {
            let mut r = [0xaa; 32];
            r[..8].copy_from_slice(&(i as u64).to_le_bytes());
            r[8..16].copy_from_slice(&amount.to_le_bytes());
            r
        });
        for head in 0..14 {
            for n in 0..=7 {
                let trace = RefCell::new(String::new());
                let mut sink = Reports::default();
                let sum = map(&[row(7, head, n)]).spot_base(
                    &[0; 20],
                    |p| {
                        assert_eq!(p, 123);
                        assert_ne!(n, 0);
                        &physical
                    },
                    |_, _| panic!(),
                    |key, raw| {
                        assert_eq!(raw, amount);
                        trace.borrow_mut().push_str(&key.to_string());
                        match key {
                            0 => panic!(),
                            5 => SpotQuote::Missing,
                            6 => SpotQuote::Converted(None),
                            _ => SpotQuote::Converted(Some(raw)),
                        }
                    },
                    |key| {
                        trace.borrow_mut().push('m');
                        match key {
                            2 => b"HYPE",
                            3 => b"HYPE!",
                            4 => b"hype",
                            6 => b"",
                            _ => panic!(),
                        }
                    },
                    &mut sink,
                );
                println!(
                    "spot {amount} {head} {n} {sum} {} -{}",
                    sink.0,
                    trace.borrow()
                );
            }
        }
    }
}

#[test]
fn ordered_through_thresholds() {
    let spot = [row(1 << 63, 4, 2)];
    let tables = TagFourTables {
        batches: VolumeMap {
            header: &[0; 72],
            rows: &[],
            index_storage: &[],
        },
        perps: &[],
        spot: map(&spot),
    };
    for (key, amount, floor, expected) in [
        (0, 100, 7, 0),
        (0, 100, 8, 1),
        (0, 101, 8, 0),
        (0, u64::MAX, 7, 2),
        (1, 101, 1, 1),
    ] {
        let mut sink = Reports::default();
        let pairs = [(0, 299), (1, amount), (1, u64::MAX)];
        let mut reads = 0;
        let result = tables.check_with_dex(
            &[key; 20],
            |_| panic!(),
            |user, sink| {
                tables.spot.spot_base(
                    user,
                    |_| panic!(),
                    |p, h| {
                        assert_eq!((p, h), (123, 4));
                        &pairs
                    },
                    |asset, v| {
                        assert_eq!(asset, 1);
                        SpotQuote::Converted(Some(v))
                    },
                    |_| panic!(),
                    sink,
                )
            },
            [(-5, 0.5)].into_iter().inspect(|_| reads += 1),
            (ScaledVlm(floor), 101),
            &mut sink,
        );
        assert_eq!(
            match result {
                Ok(()) => 0,
                Err(TagFourFailure::Rejected(r)) if r.code == 0x187 => 1,
                Err(TagFourFailure::BaseOutOfRange) => 2,
                _ => panic!(),
            },
            expected
        );
        assert_eq!(reads, usize::from(expected != 2));
        assert_eq!(sink.0, usize::from(expected == 2));
    }
}

#[test]
#[should_panic]
fn truncated_ring() {
    map(&[row(2, 1, 2)]).spot_base(
        &[0; 20],
        |_| &[[0; 32]],
        |_, _| panic!(),
        |_, _| panic!(),
        |_| panic!(),
        &mut Reports::default(),
    );
}
