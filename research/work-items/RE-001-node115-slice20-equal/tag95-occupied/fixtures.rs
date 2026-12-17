use node115_slice20_equal::{queue::*, tag95_order::Ordered, tracker::*};
fn put(m: &mut [u8], a: usize, v: usize) {
    m[a..a + 8].copy_from_slice(&v.to_le_bytes())
}
fn main() {
    let mut m = vec![0; 20000];
    let key = QueueKey::retained(Ordered::Slot3);
    let mut rows = Rows::new();
    rows.push_back(QueueRow::new(QueueKey::retained(Ordered::Slot3), [0; 64]));
    for cap in 1..=16 {
        for head in 0..cap {
            for len in 0..=cap {
                for (a, v) in [(24, cap), (32, 64), (40, head), (48, len)] {
                    put(&mut m, a, v)
                }
                let r = tracker_record(&m).unwrap();
                assert_eq!(retained_hit(&m, &key, |_| None, Some(&rows)), Ok(r));
                assert_eq!(
                    retained_hit(&m, &key, |_| None, Some(&Rows::new())),
                    Ok(None)
                );
                println!("{}", r.unwrap_or(0));
            }
        }
    }
    put(&mut m, 24, 1 << 63);
    for depth in 0..=3 {
        put(&mut m, 40, depth);
        for at in 0..=depth + 1 {
            for i in 0..=depth {
                let n = 64 + i * 3200;
                put(&mut m, n + 0xbba, usize::from(i == at));
                put(&mut m, n + 0xbc0, n + 3200);
            }
            println!("{}", tracker_record(&m).unwrap().unwrap_or(0));
        }
    }
    // Inner leaf precedes the selected outer record.
    put(&mut m, 32, 15000);
    put(&mut m, 15000 + 0xbba, 1);
    put(&mut m, 15240, 1 << 63);
    put(&mut m, 15248, 64);
    put(&mut m, 64 + 0xd1a, 1);
    put(&mut m, 64 + 0x2c0, 95);
    assert_eq!(
        retained_hit(&m, &key, |a| (a == 768).then_some(key.payload()), None),
        Ok(Some(15000))
    );
    put(&mut m, 15000 + 0xbba, 12);
    assert_eq!(tracker_record(&m), Err(SearchError::Image));
    put(&mut m, 32, usize::MAX);
    assert_eq!(tracker_record(&m), Err(SearchError::Image));
    put(&mut m, 24, 4);
    put(&mut m, 48, 1);
    put(&mut m, 40, 4);
    assert_eq!(tracker_record(&m), Err(SearchError::Image));
    put(&mut m, 40, 1);
    assert_eq!(tracker_record(&m), Err(SearchError::Image));
}
