use std::collections::BTreeMap;
fn main() {
    let mut table = BTreeMap::new();
    for k in (1u8..=71).rev() {
        table.insert([k; 20], [192, 0, 2, k]);
    }
    for q in 1u8..=72 {
        let mut visited = 0;
        let hit = table.values().any(|ip| {
            visited += 1;
            *ip == [192, 0, 2, q]
        });
        println!("{q} {} {visited}", u8::from(hit));
    }
}
