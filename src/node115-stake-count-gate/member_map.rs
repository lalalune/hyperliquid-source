//! RE-008 #115. Joint membership predicate and iterator codegen probe.
use std::collections::BTreeSet;
type Key = [u8; 20];

#[no_mangle]
pub fn member_count(
    q: &f64,
    members: &&BTreeSet<Key>,
    selected: &std::collections::BTreeMap<Key, ()>,
) -> bool {
    if *q == 0.0 {
        return true;
    }
    let mut n = 0u64;
    let mut it = selected.keys();
    while let Some(&key) = it.next() {
        n += members.contains(&key) as u64;
    }
    (n as f64) > *q * members.len() as f64
}
// Retain the same iterator specialization as a separately callable entry.
use std::collections::btree_map::Iter;
type I<'a> = Iter<'a, [u8; 20], ()>;
#[no_mangle]
pub fn advance<'a>() -> fn(&mut I<'a>) -> Option<(&'a [u8; 20], &'a ())> {
    I::next
}
fn main() {
    std::hint::black_box((advance(), member_count as *const ()));
}

#[test]
fn projected_membership() {
    use std::collections::BTreeMap;
    let key = |n: u32| {
        let mut k = [0xaa; 20];
        k[16..].copy_from_slice(&n.to_be_bytes());
        k
    };
    for size in [0, 1, 11, 12, 127, 128, 4096] {
        let members: BTreeSet<_> = (0..size).map(|i| key(i * 2)).collect();
        let mut selected = BTreeMap::new();
        for i in (0..size).rev() {
            selected.insert(key(i), ());
            selected.insert(key(i), ());
        }
        let mut it = selected.iter();
        for i in 0..size {
            assert_eq!(advance()(&mut it).unwrap().0, &key(i));
        }
        assert_eq!(advance()(&mut it), None);
        assert_eq!(advance()(&mut it), None);
        for q in [
            -0.0,
            -1.0,
            0.5,
            f64::from_bits(0.5f64.to_bits() - 1),
            1.0,
            f64::NAN,
        ] {
            let expected = q == 0.0 || ((size + 1) / 2) as f64 > q * size as f64;
            assert_eq!(member_count(&q, &&members, &selected), expected);
        }
    }
}
