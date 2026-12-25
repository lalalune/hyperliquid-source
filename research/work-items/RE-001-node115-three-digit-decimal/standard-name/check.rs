use std::collections::BTreeMap;
fn main() {
    let input = std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap();
    let map: BTreeMap<_, u8> = input
        .lines()
        .rev()
        .take(81)
        .map(|line| {
            let (id, key) = line.split_once(' ').unwrap();
            (key.as_bytes(), id.parse().unwrap())
        })
        .collect();
    assert_eq!(map.len(), 81);
    let mut count = 0;
    let mut check = |name: &[u8]| {
        assert_eq!(
            decimal::standard_name_id(name),
            map.get(name).copied(),
            "{name:?}"
        );
        count += 1;
    };
    for &name in map.keys() {
        let mut sample = name.to_vec();
        for i in 0..name.len() {
            check(&name[..i]);
            for b in 0..=255 {
                sample[i] = b;
                check(&sample);
            }
            sample[i] = name[i];
        }
        sample.push(0);
        check(&sample);
    }
    for n in [36, 64, 65, 65535, 65536] {
        check(&vec![b'a'; n]);
    }
    println!("{count} lookup comparisons passed");
}
