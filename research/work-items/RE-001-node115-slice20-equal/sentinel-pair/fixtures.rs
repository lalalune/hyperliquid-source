use model::Range;
use std::io::Read;

fn parse(row: &[u8]) -> [Range<'_>; 2] {
    let word = |i| u64::from_le_bytes(row[i..i + 8].try_into().unwrap());
    [8, 32].map(|i| Range {
        marker: word(i),
        bytes: &row[i + 8..i + 8 + word(i + 16) as usize],
    })
}

fn main() {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(input.len() % 113, 0);
    for (i, row) in input.chunks_exact(113).enumerate() {
        assert_eq!(model::tag116(&parse(row), &parse(&row[56..])) as u8, row[112], "row {i}");
    }
    println!("passed {} rows", input.len() / 113);
}
