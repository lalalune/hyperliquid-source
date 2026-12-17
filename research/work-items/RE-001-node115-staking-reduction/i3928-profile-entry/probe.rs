use node115_staking_projection::{
    profiles::{locate, Entry},
    ProjectedRow,
};
use std::io::{self, Read};
fn main() {
    let mut arena = [0u8; 8192];
    let mut input = io::stdin().lock();
    while input.read_exact(&mut arena).is_ok() {
        let row = ProjectedRow {
            total: u64::from_le_bytes(arena[24..32].try_into().unwrap()),
            first: arena[32..52].try_into().unwrap(),
            second: arena[52..72].try_into().unwrap(),
        };
        match locate(arena[..24].try_into().unwrap(), row, |a| {
            arena.get((a - 0x600000000) as usize..)
        })
        .unwrap()
        {
            Entry::Duplicate => println!("1"),
            Entry::Empty => println!("0 empty"),
            Entry::Vacant { leaf, index } => println!("0 {leaf} {index}"),
        }
    }
}
