use model::Range;
use std::io::Read;

fn parse(row: &[u8]) -> (Range<'_>, [u64; 2]) {
    let word = |i| u64::from_le_bytes(row[i..i + 8].try_into().unwrap());
    let range = Range {
        marker: word(8),
        bytes: &row[16..16 + word(24) as usize],
    };
    (range, [word(32), word(40)])
}

fn main() {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    assert_eq!(input.len() % 98, 0);
    for (i, row) in input.chunks_exact(98).enumerate() {
        let (a, b) = (parse(row), parse(&row[48..]));
        assert_eq!(
            model::tag116(&[a.0, a.0], &[b.0, a.0]),
            model::single(a.0, b.0)
        );
        let result = match row[96] {
            4 | 74 | 121 => model::single(a.0, b.0),
            84 => model::tag84(&a, &b),
            _ => unreachable!(),
        };
        assert_eq!(result as u8, row[97], "row {i}");
    }
    println!("passed {} rows", input.len() / 98);
}
