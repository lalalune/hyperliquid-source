use model::Field;
use std::io::Read;

fn fixed(r: &[u8]) -> (Field<u32>, [u8; 20]) {
    let marker = u32::from_le_bytes(r[8..12].try_into().unwrap());
    let value = u32::from_le_bytes(r[12..16].try_into().unwrap());
    (Field { marker, value }, r[16..36].try_into().unwrap())
}

fn variable(r: &[u8]) -> (Field<u64>, &[u8]) {
    let marker = u32::from_le_bytes(r[8..12].try_into().unwrap());
    let value = u64::from_le_bytes(r[16..24].try_into().unwrap());
    (Field { marker, value }, &r[32..32 + usize::from(r[40])])
}

fn main() {
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).unwrap();
    let mut count = 0;
    for row in data.chunks_exact(98) {
        let (a, b) = row.split_at(48);
        let actual = match row[96] {
            46 => model::tag46(&fixed(a), &fixed(b)),
            72 => model::tag72(&variable(a), &variable(b)),
            _ => unreachable!(),
        };
        assert_eq!(actual, row[97] != 0, "row {count}");
        count += 1;
    }
    assert_eq!(data.len(), count * 98);
    println!("{count} comparisons passed");
}
