use node115_latency_ema_projection::{line::Rows, Row};

#[test]
fn sort_dispatch_and_post_compaction_storage() {
    for n in [0, 1, 2, 19, 20, 21, 63, 64, 65, 129] {
        for lane in 0..20 {
            let key = |i: u8| {
                let mut bytes = [0xff; 20];
                bytes[lane] = i;
                bytes
            };
            for repeat in [false, true] {
                let mut input = Vec::with_capacity(300);
                if repeat {
                    for i in 0..n {
                        input.push(Row {
                            key: key(i),
                            value: 9.0,
                        });
                    }
                }
                for i in (0..n).rev() {
                    input.push(Row {
                        key: key(i),
                        value: -(i as f64),
                    });
                }
                let pairs: Vec<_> = match Rows::from_projected(input) {
                    Rows::Small(q) => {
                        assert!(n <= 64 && q.as_slices().1.is_empty());
                        q.into_iter().map(|r| (r.key, r.value)).collect()
                    }
                    Rows::Large(m) => {
                        assert!(n > 64);
                        m.into_iter().collect()
                    }
                };
                assert_eq!(pairs.len(), usize::from(n));
                for (i, (k, v)) in (0..n).zip(pairs) {
                    assert_eq!(k, key(i));
                    assert_eq!(v.to_bits(), (-(i as f64)).to_bits());
                }
            }
        }
    }
}
