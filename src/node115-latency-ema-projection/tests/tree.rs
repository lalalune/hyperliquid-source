use node115_latency_ema_projection::{DenominatorNotPositive, Key, Slot, Tracker, Trackers};
use std::collections::BTreeMap;
use std::mem::{offset_of, size_of};

fn key(i: u32) -> Key {
    let mut k = [0xff; 20];
    k[16..].copy_from_slice(&i.to_be_bytes());
    k
}

fn tracker(i: u32) -> Tracker {
    Tracker {
        prefix: [0xff; 16],
        numerator: i as f64,
        denominator: 2.,
        tail: [0xff; 72],
    }
}

#[test]
fn tree_layout_and_descent() {
    assert_eq!(size_of::<Tracker>(), 104);
    assert_eq!(offset_of!(Tracker, numerator), 16);
    assert_eq!(offset_of!(Tracker, denominator), 24);
    for n in [0, 1, 11, 12, 1025] {
        let map = (1..=n)
            .rev()
            .map(|i| (key(2 * i), tracker(i)))
            .collect::<BTreeMap<_, _>>();
        let rows = Trackers::Tree(map);
        for q in 0..=2 * n + 1 {
            let hit = rows.project(&key(q)).unwrap();
            if q != 0 && q % 2 == 0 {
                let row = hit.unwrap();
                assert_eq!(row.key, key(q));
                assert_eq!(row.value, q as f64 / 4.);
            } else {
                assert_eq!(hit, None);
            }
        }
    }
}
#[test]
fn selected_lanes_in_both_representations() {
    let mut tree = BTreeMap::new();
    let mut slots = std::collections::VecDeque::new();
    for (i, (num, den)) in [
        (f64::NAN, -0.),
        (-0., 2.),
        (1., f64::NAN),
        (1., -1.),
        (f64::INFINITY, 1.),
    ]
    .into_iter()
    .enumerate()
    {
        let k = key(i as u32);
        tree.insert(
            k,
            Tracker {
                numerator: num,
                denominator: den,
                ..tracker(0)
            },
        );
        slots.push_back(Slot {
            key: k,
            opaque: [255; 20],
            numerator: num,
            denominator: den,
            tail: [255; 72],
        });
    }
    for table in [Trackers::Tree(tree), Trackers::Ordinary(slots)] {
        for (i, expected) in [(0, 0), (1, 1 << 63), (4, 0)] {
            assert_eq!(
                table.project(&key(i)).unwrap().unwrap().value.to_bits(),
                expected
            );
        }
        for i in [2, 3] {
            assert_eq!(table.project(&key(i)), Err(DenominatorNotPositive));
        }
        for lane in 0..20 {
            let mut miss = key(0);
            miss[lane] ^= 128;
            assert_eq!(table.project(&miss), Ok(None));
        }
    }
}
