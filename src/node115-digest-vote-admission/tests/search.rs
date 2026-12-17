use node115_digest_vote_admission::support::{FlatRow, Payload, locate20, locate32};
use std::collections::VecDeque;

fn ring<const N: usize>(n: usize, head: usize) -> VecDeque<FlatRow<[u8; N]>> {
    let mut rows = VecDeque::with_capacity(65);
    for i in 0..head + n {
        let mut key = [0x80; N];
        key[N - 1] = (2 * i.saturating_sub(head) + 1) as u8;
        rows.push_back(FlatRow {
            key,
            value: Payload([!key[N - 1]; 72]),
        });
        if i < head {
            rows.pop_front();
        }
    }
    rows
}

#[test]
fn ranks_across_the_split() {
    assert_eq!(size_of::<FlatRow<[u8; 20]>>(), 96);
    assert_eq!(size_of::<FlatRow<[u8; 32]>>(), 104);
    for n in [0, 1, 2, 7, 31, 32, 63, 64, 65] {
        for head in 0..65 {
            let short = ring::<20>(n, head);
            let long = ring::<32>(n, head);
            assert_eq!(short.as_slices().1.len(), (head + n).saturating_sub(65));
            for x in 0..=2 * n {
                let mut key = [0x80; 32];
                key[31] = x as u8;
                let rank = if x % 2 == 0 { Err(x / 2) } else { Ok(x / 2) };
                assert_eq!(locate20(&short, key[12..].try_into().unwrap()), rank);
                assert_eq!(locate32(&long, &key), rank);
            }
        }
    }
}
