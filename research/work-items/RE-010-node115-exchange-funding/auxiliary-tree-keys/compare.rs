use node115_funding_read_reset::{CollectedPremium, FundingTime, Row, SampleInterval, Sampling};
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(v.len(), 3 + v[2] as usize);
        let mut state = Sampling {
            first: FundingTime([17, 0, 0]),
            latest: FundingTime([0; 3]),
            interval: SampleInterval {
                milliseconds: 1000.try_into().unwrap(),
                last_bucket: 0,
            },
        };
        let mut rows = [Row {
            group_word: 0,
            item_count: 0,
            samples: Default::default(),
        }];
        let aux = state
            .sample(
                FundingTime([1970 << 13 | 17, 1, 1]),
                FundingTime([17, 2, 0]),
                &mut rows,
                &[()],
                || panic!(),
                |_, _, _| {
                    (
                        1 << 63,
                        v[3..]
                            .iter()
                            .enumerate()
                            .map(|(i, &key)| CollectedPremium {
                                key,
                                tag: 1,
                                word: 1000 + i as u64,
                            })
                            .collect(),
                    )
                },
            )
            .unwrap();
        let keys: Vec<_> = Sampling::auxiliary_entries(&aux, v[0].try_into().unwrap())
            .map(|(key, _)| key)
            .collect();
        print!("{line} | {}", keys.len());
        for key in keys {
            assert!(std::ptr::eq(key, aux.get_key_value(key).unwrap().0));
            print!(" {key}");
        }
        println!();
    }
}
