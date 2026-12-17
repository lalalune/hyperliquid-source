use node115_staking_projection::{
    profile_insert::{insert, Outcome},
    ProjectedRow,
};
use std::io::{self, Read, Write};
fn main() {
    let mut arena = [0u8; 8192];
    let mut input = io::stdin().lock();
    let mut output = io::BufWriter::new(io::stdout().lock());
    while input.read_exact(&mut arena).is_ok() {
        let row = ProjectedRow {
            total: u64::from_le_bytes(arena[24..32].try_into().unwrap()),
            first: arena[32..52].try_into().unwrap(),
            second: arena[52..72].try_into().unwrap(),
        };
        let (header, data) = arena.split_at_mut(24);
        let flag = match insert(
            header.try_into().unwrap(),
            data,
            0x600000018,
            Some(0x600000080),
            row,
        )
        .unwrap()
        {
            Outcome::Inserted => 0,
            Outcome::Duplicate => 1,
            Outcome::NeedsSplit => 2,
        };
        output.write_all(&[flag]).unwrap();
        output.write_all(&arena).unwrap();
    }
}
