use node115_funding_read_reset::AuxiliarySelection;
use node115_funding_read_reset::{CollectedPremium, FundingTime, Row, SampleInterval, Sampling};
use node115_packed_date_difference::{Words, difference};

fn words(FundingTime([date_word, seconds_word, nanos_word]): FundingTime) -> Words {
    Words {
        date_word,
        seconds_word,
        nanos_word,
    }
}
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(v.len(), 5 + v[4] as usize);
        let mut state = Sampling {
            first: FundingTime([2024 << 13 | 17, 1, 0]),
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
                FundingTime([v[3] as u32, 2, 0]),
                &mut rows,
                &[()],
                || panic!(),
                |_, _, _| {
                    (
                        1 << 63,
                        v[5..]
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
        let selection = state.select_auxiliary(
            &aux,
            v[0].try_into().unwrap(),
            f64::from_bits(v[2]),
            |a, b| {
                assert!(!aux.is_empty());
                difference(words(a), words(b)).map(|d| (d.seconds, d.nanos))
            },
        );
        print!("{line} |");
        match selection {
            AuxiliarySelection::Skipped => println!(" 0"),
            AuxiliarySelection::DifferenceFault => println!(" 2"),
            AuxiliarySelection::Built(keys) => {
                print!(" 1 {}", keys.len());
                for key in keys {
                    assert!(std::ptr::eq(key, aux.get_key_value(key).unwrap().0));
                    print!(" {key}");
                }
                println!();
            }
        }
    }
}
