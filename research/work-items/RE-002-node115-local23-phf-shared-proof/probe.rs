// Independent consumer of the licensed generator and runtime lookup.
fn main() {
    let input = std::io::read_to_string(std::io::stdin()).unwrap();
    let rows: Vec<_> = input
        .leak()
        .lines()
        .map(|line| {
            let (op, name) = line.split_once(' ').unwrap();
            (name, op.parse::<u8>().unwrap())
        })
        .collect();
    let names: Vec<_> = rows.iter().map(|r| r.0).collect();
    let state = phf_generator::generate_hash(&names);
    let entries = state.map.iter().map(|&i| rows[i]).collect::<Vec<_>>();
    let index = |name: &str, d: &[(u32, u32)]| {
        phf_shared::get_index(&phf_shared::hash(name, &state.key), d, rows.len()) as usize
    };
    let mut corrupt = state.disps.clone();
    corrupt[0].1 = corrupt[0].1.wrapping_add(1);
    let changed = names
        .iter()
        .filter(|n| index(n, &state.disps) != index(n, &corrupt))
        .count();
    assert!(changed > 0);
    println!("{:016x} {changed}", state.key);
    for &(a, b) in &state.disps {
        print!("{a} {b} ");
    }
    println!();
    let map = phf::Map {
        key: state.key,
        entries: entries.leak(),
        disps: state.disps.leak(),
    };
    for (slot, &(name, op)) in map.entries.iter().enumerate() {
        assert_eq!(index(name, map.disps), slot);
        assert_eq!(map.get(name), Some(&op));
        print!("{op} ");
    }
    println!();
    assert_eq!(map.get("push32"), None);
}
