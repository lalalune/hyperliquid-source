// Independent host-only consumer of the vendored public APIs.
fn main() {
    let names: Vec<_> = std::env::args().skip(1).collect();
    let keys: Vec<_> = names.iter().map(String::as_str).collect();
    let table = phf_generator::generate_hash(&keys);
    let mut rng = fastrand::Rng::with_seed(1234567890);
    let draw = (1..=10000).find(|_| rng.u64(..) == table.key).unwrap();
    for (slot, &i) in table.map.iter().enumerate() {
        let h = phf_shared::hash(keys[i], &table.key);
        assert_eq!(
            phf_shared::get_index(&h, &table.disps, keys.len()) as usize,
            slot
        );
    }
    let wrong = fastrand::Rng::with_seed(1234567891).u64(..);
    let misses = table
        .map
        .iter()
        .enumerate()
        .filter(|&(slot, &i)| {
            let h = phf_shared::hash(keys[i], &wrong);
            phf_shared::get_index(&h, &table.disps, keys.len()) as usize != slot
        })
        .count();
    assert!(misses > 0);
    println!("{draw} {:016x} {wrong:016x} {misses}", table.key);
    for (a, b) in table.disps {
        println!("{a} {b}");
    }
}
