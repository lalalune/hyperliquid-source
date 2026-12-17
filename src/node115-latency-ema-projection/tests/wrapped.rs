use node115_latency_ema_projection::{locate, project_ordinary, DenominatorNotPositive, Slot};
use std::collections::VecDeque;
use std::mem::{offset_of, size_of};

fn slot(k: u8, i: usize) -> Slot {
    let mut key = [0; 20];
    key[19] = k;
    Slot {
        key,
        opaque: [255; 20],
        numerator: (i + 1) as f64,
        denominator: 2.0,
        tail: [255; 72],
    }
}

#[test]
fn every_split_and_length() {
    assert_eq!(size_of::<Slot>(), 128);
    assert_eq!(offset_of!(Slot, key), 0);
    assert_eq!(offset_of!(Slot, numerator), 40);
    assert_eq!(offset_of!(Slot, denominator), 48);
    for cap in 1..=16 {
        for head in 0..cap {
            for len in 0..=cap {
                let mut rows = VecDeque::with_capacity(cap);
                rows.resize(cap, slot(0, 0));
                for _ in 0..head {
                    rows.pop_front();
                }
                rows.resize(cap, slot(0, 0));
                rows.truncate(len);
                for (i, row) in rows.iter_mut().enumerate() {
                    *row = slot(127 + 2 * (i / 3) as u8, i);
                }
                let split = (cap - head).min(len);
                assert_eq!(rows.as_slices().0.len(), split);
                for k in 126..=139 {
                    let key = slot(k, 0).key;
                    let expected = if split < len && rows[split].key == key {
                        Ok(split)
                    } else if let Some(i) = rows.iter().rposition(|r| r.key == key) {
                        Ok(i)
                    } else {
                        Err(rows.iter().take_while(|r| r.key < key).count())
                    };
                    assert_eq!(locate(&rows, &key), expected);
                    assert_eq!(
                        project_ordinary(&rows, &key).unwrap().map(|r| r.value),
                        expected.ok().map(|i| (i + 1) as f64 / 2.0)
                    );
                }
            }
        }
    }
}

#[test]
fn only_the_selected_denominator_can_fail() {
    let mut rows = VecDeque::from([slot(1, 0), slot(2, 1)]);
    rows[1].denominator = f64::NAN;
    assert_eq!(
        project_ordinary(&rows, &rows[1].key),
        Err(DenominatorNotPositive)
    );
    assert_eq!(
        project_ordinary(&rows, &rows[0].key)
            .unwrap()
            .unwrap()
            .value,
        0.5
    );
    assert_eq!(project_ordinary(&rows, &[0; 20]), Ok(None));
}
