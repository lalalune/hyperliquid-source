// SPDX-License-Identifier: MIT
extern crate referral_total;
use referral_total::VolumeUser;
pub enum Answer {
    Short(f64),
    Reached,
    Found(Vec<u8>, Vec<[u64; 11]>, usize),
}
#[no_mangle]
pub fn miss(user: Option<&VolumeUser>) -> Answer {
    match user {
        None => Answer::Short(10000.0),
        Some(u) => {
            let n = u.total_volume();
            if n >= 1_000_000 {
                Answer::Reached
            } else {
                Answer::Short((1_000_000 - n) as f64 / 100.0)
            }
        }
    }
}

#[test]
fn boundaries() {
    use referral_total::{TokenVolume, TokenVolumes};
    assert_eq!(std::mem::size_of::<Answer>(), 56);
    let check = |answer: Answer, expected: Option<f64>| match (answer, expected) {
        (Answer::Short(x), Some(y)) => assert_eq!(x.to_bits(), y.to_bits()),
        (Answer::Reached, None) => (),
        _ => panic!("unexpected return arm"),
    };
    check(miss(None), Some(10000.0));
    let mut count = 0;
    for (values, expected) in [
        (vec![], Some(10000.0)),
        (vec![1], Some(9999.99)),
        (vec![500000, 499998], Some(0.02)),
        (vec![999999], Some(0.01)),
        (vec![999999, 1], None),
        (vec![1000001], None),
        (vec![1 << 63], None),
        (vec![u64::MAX, 1], None),
    ] {
        let entries = values
            .into_iter()
            .enumerate()
            .map(|(i, n)| (i as u64, TokenVolume::new(n)));
        for ledger in [
            TokenVolumes::Deque(entries.clone().collect()),
            TokenVolumes::Tree(entries.collect()),
        ] {
            check(miss(Some(&VolumeUser::new(ledger))), expected);
            count += 1;
        }
    }
    println!("absent plus {count} ledger cases");
}
