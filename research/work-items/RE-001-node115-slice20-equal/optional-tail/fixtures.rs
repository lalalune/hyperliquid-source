use std::io::Read;
fn main() {
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).unwrap();
    let mut count = 0;
    for row in data.chunks_exact(137) {
        let unpack = |start: usize| {
            let r = &row[start..start+68];
            model::Payload {
                marker: u32::from_le_bytes(r[8..12].try_into().unwrap()),
                value: u64::from_le_bytes(r[16..24].try_into().unwrap()),
                bytes: &r[32..32+usize::from(r[40])],
                tail: r[48..68].try_into().unwrap(),
            }
        };
        assert_eq!(model::tag55(&unpack(0), &unpack(68)), row[136] != 0, "row {count}");
        count += 1;
    }
    assert_eq!(data.len(), count * 137);
    println!("{count} tag55 comparisons passed");
}
