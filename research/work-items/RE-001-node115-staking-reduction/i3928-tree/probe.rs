use node115_staking_projection::project_descriptor;
use std::io::{self, Read};

fn main() {
    let mut input = io::stdin().lock();
    loop {
        let mut size = [0; 4];
        if input.read(&mut size[..1]).unwrap() == 0 {
            break;
        }
        input.read_exact(&mut size[1..]).unwrap();
        let mut arena = vec![0; u32::from_le_bytes(size) as usize];
        input.read_exact(&mut arena).unwrap();
        let row = project_descriptor(arena[..72].try_into().unwrap(), |addr| {
            let start = addr.checked_sub(0x600000000)? as usize;
            arena.get(start..)
        })
        .unwrap();
        for b in row.to_bytes() {
            print!("{b:02x}");
        }
        println!();
    }
}
