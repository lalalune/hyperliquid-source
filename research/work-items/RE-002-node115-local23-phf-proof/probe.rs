// Host only. Use the declared numeric values as the payload.
fn main() {
    let mut args = std::env::args().skip(1);
    let mut rows = Vec::new();
    while let Some(name) = args.next() {
        let key: &'static str = name.leak();
        rows.push((key, u8::from_str_radix(&args.next().unwrap(), 16).unwrap()));
    }
    let keys: Vec<_> = rows.iter().map(|r| r.0).collect();
    let state = phf_generator::generate_hash(&keys);
    let entries: Vec<_> = state.map.iter().map(|&i| rows[i]).collect();
    let map = phf::Map {
        key: state.key,
        disps: state.disps.leak(),
        entries: entries.leak(),
    };
    for (key, value) in rows {
        assert_eq!(map.get(key).copied(), Some(value));
    }
    let index = |s: &str| phf_shared::get_index(
        &phf_shared::hash(s, &map.key), map.disps, map.entries.len()
    );
    let slot = index("EXCHANGE");
    let miss = (0..10000).map(|i| format!("EXCHANGE{i}"))
        .find(|s| index(s) == slot).unwrap();
    assert_eq!(map.get(&miss[..]), None);
    println!("{} {} {}", map.get("EXCHANGE").unwrap(), slot, miss);
}
