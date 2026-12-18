#[path = "../../../src/node115-db/src/block_reader/key_separator.rs"]
mod recovered;
use recovered::*;

// Independent candidate oracle: enumerate incremented prefixes in order,
// retaining the earliest one strictly below limit. No production branch model.
fn oracle(key: &[u8], limit: &[u8]) -> Vec<u8> {
    let shared = key.iter().zip(limit).take_while(|(a, b)| a == b).count();
    if shared == key.len().min(limit.len()) || key >= limit {
        return key.to_vec();
    }
    for j in shared..key.len() {
        if key[j] == 255 {
            continue;
        }
        let mut candidate = key[..=j].to_vec();
        candidate[j] += 1;
        if candidate.as_slice() < limit {
            return candidate;
        }
    }
    key.to_vec()
}
fn check(key: &[u8], limit: &[u8]) {
    let mut got = key.to_vec();
    shortest_separator(&mut got, limit);
    assert_eq!(got, oracle(key, limit), "key={key:?} limit={limit:?}");
    assert!(got.len() <= key.len());
    if key < limit {
        assert!(got.as_slice() >= key && got.as_slice() < limit);
    }
    let mut reversed = key.to_vec();
    reverse_shortest_separator(&mut reversed, limit);
    let expected = (1..=key.len())
        .find(|&n| &key[..n] > limit)
        .map(|n| &key[..n]);
    // A prefix relationship is deliberately not shortened by the target.
    let prefix_related = key.starts_with(limit) || limit.starts_with(key);
    assert_eq!(
        reversed.as_slice(),
        if key > limit && !prefix_related {
            expected.unwrap()
        } else {
            key
        }
    );
    let mut next = key.to_vec();
    short_successor(&mut next);
    let possible: Vec<_> = (0..key.len()).filter(|&n| key[n] < 255).collect();
    if let Some(&at) = possible.first() {
        let mut expected = key[..=at].to_vec();
        expected[at] += 1;
        assert_eq!(next, expected);
        assert!(next.as_slice() > key);
    } else {
        assert_eq!(next, key);
    }
}
#[test]
fn exhaustive_boundary_alphabet() {
    let mut keys = vec![vec![]];
    for size in 1..=4 {
        for mut code in 0..4usize.pow(size) {
            let mut key = vec![0; size as usize];
            for b in &mut key {
                *b = [0, 1, 254, 255][code % 4];
                code /= 4;
            }
            keys.push(key);
        }
    }
    for a in &keys {
        for b in &keys {
            check(a, b);
        }
    }
    assert_eq!(keys.len() * keys.len(), 116281);
}
#[test]
fn every_mismatch_byte_pair() {
    for a in 0..=255 {
        for b in 0..=255 {
            check(&[42, a, 255, 0, 255], &[42, b]);
            check(&[42, a, 255, 0, 255], &[42, b, 0]);
        }
    }
}
#[test]
fn fixed_regressions_and_long_prefix() {
    for (a, b, want) in [
        (&b"abc"[..], &b"abd"[..], &b"abc"[..]),
        (b"abc", b"abde", b"abd"),
        (b"abc\xff\xfeZZ", b"abd", b"abc\xff\xff"),
        (b"abc\xff\xff", b"abd", b"abc\xff\xff"),
        (b"ab", b"abc", b"ab"),
        (b"zab", b"a", b"zab"),
    ] {
        let mut got = a.to_vec();
        shortest_separator(&mut got, b);
        assert_eq!(got, want);
        check(a, b);
    }
    for n in [0, 1, 7, 8, 127, 128, 4096] {
        let mut a = vec![255; n];
        let mut b = a.clone();
        a.extend([0, 255, 254, 1]);
        b.push(1);
        check(&a, &b);
    }
}
