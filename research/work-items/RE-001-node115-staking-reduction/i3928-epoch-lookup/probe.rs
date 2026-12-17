use node115_staking_projection::project_members;
use node115_validator_epoch_ring::{EpochLookup, lookup_epoch};
use std::io::{self, Read};

fn main() {
    let mut input = io::stdin().lock();
    let mut header = [0; 12];
    while input.read_exact(&mut header).is_ok() {
        let mut arena = vec![0; u32::from_le_bytes(header[..4].try_into().unwrap()) as usize];
        let query = u64::from_le_bytes(header[4..].try_into().unwrap());
        input.read_exact(&mut arena).unwrap();
        let resolve = |addr: u64| arena.get(addr.checked_sub(0x600000000)? as usize..);
        match lookup_epoch(arena[..32].try_into().unwrap(), query, resolve) {
            Err(_) => println!("bounds"),
            Ok(EpochLookup::Missing) => println!("155 0"),
            Ok(EpochLookup::Selected { epoch, members }) => {
                print!(
                    "418 {epoch} {}",
                    members.as_ptr().addr() - arena.as_ptr().addr()
                );
                project_members(members, resolve, |row| {
                    print!(" ");
                    for byte in row.to_bytes() {
                        print!("{byte:02x}");
                    }
                    Some(())
                })
                .unwrap();
                println!();
            }
        }
    }
}
