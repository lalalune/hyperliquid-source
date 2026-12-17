use node115_staking_projection::project_members;
use std::io::{self, Read};
fn main() {
    let mut input = io::stdin().lock();
    let mut size = [0; 4];
    while input.read_exact(&mut size).is_ok() {
        let mut arena = vec![0; u32::from_le_bytes(size) as usize];
        input.read_exact(&mut arena).unwrap();
        project_members(
            arena[..48].try_into().unwrap(),
            |a| arena.get(a.checked_sub(0x600000000)? as usize..),
            |row| {
                for b in row.to_bytes() {
                    print!("{b:02x}");
                }
                Some(())
            },
        )
        .unwrap();
        println!();
    }
}
