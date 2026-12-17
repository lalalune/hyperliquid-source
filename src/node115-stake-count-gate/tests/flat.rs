#[path = "../flat.rs"]
mod flat;
use flat::FlatRing;
use node115_stake_count_gate::evaluate;

#[test]
fn independent_wrapped_fields_and_invalid_ranges() {
    let mut rows = [[0xab; 96]; 4];
    for (i, row) in rows.iter_mut().enumerate() {
        row[..20].fill(0);
        row[19] = i as u8;
    }
    let key = |i: usize| -> [u8; 20] { rows[i][..20].try_into().unwrap() };
    let weights = [(key(0), 1), (key(1), 1), (key(3), 2)].into();
    let members = [key(1), key(2)].into();
    let first = FlatRing {
        rows: &rows,
        head: 7,
        len: 2,
    };
    let second = FlatRing { head: 1, ..first };
    let bad = FlatRing { head: 8, ..first };
    let keys = |r: FlatRing| r.keys().unwrap().collect::<Vec<_>>();
    let check = |a, b| evaluate(&keys(a), &keys(b), &weights, 0.5, &members);
    assert!(check(first, second));
    assert!(!check(first, first));
    assert!(!check(second, second));
    assert!(bad.keys().is_none());
    assert!(FlatRing { len: 5, ..first }.keys().is_none());
    assert_eq!(
        FlatRing {
            head: usize::MAX,
            len: 0,
            ..first
        }
        .keys()
        .unwrap()
        .count(),
        0
    );
}
