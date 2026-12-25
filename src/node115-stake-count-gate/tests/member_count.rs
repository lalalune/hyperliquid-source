#[path = "../member_count.rs"]
mod rebuilt;
use node115_stake_count_gate::evaluate;
use rebuilt::member_count;

#[test]
fn ordered_strict_fraction_and_full_key_search() {
    let key = |i| {
        let mut k = [0x83; 20];
        k[19] = i;
        k
    };
    let members = (0..128).map(|i| key(2 * i)).collect();
    let selected = (0..128).map(key).collect();
    let check = |q| member_count(&q, &&members, &selected);
    assert!(!check(0.5));
    assert!(check(f64::from_bits(0.5f64.to_bits() - 1)));
    assert!(!check(f64::NAN));
    assert!(!check(f64::INFINITY));
    assert!(check(f64::NEG_INFINITY));
    for q in [0.0, -0.0] {
        assert!(member_count(&q, &&Default::default(), &Default::default()));
    }
    assert!(!member_count(&-1.0, &&Default::default(), &selected));

    // Force the stake arm true and compare to the earlier two-stage model.
    let weights = [(key(0), 1)].into();
    for n in 0..=255 {
        let keys: Vec<_> = (0..n).map(key).collect();
        let set = keys.iter().copied().collect();
        for q in [-0.0, 0.25, 0.5, 2.0 / 3.0, 1.0, f64::NAN] {
            assert_eq!(
                member_count(&q, &&members, &set),
                evaluate(&[key(0)], &keys, &weights, q, &members)
            );
        }
    }
}
