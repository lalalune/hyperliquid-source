use node115_staking_projection::profile_build::{Stop, build_in};
use node115_validator_epoch_ring::{EpochLookup, lookup_epoch};
use std::io::{self, Read};
fn main() {
    let mut input = io::stdin().lock();
    let mut size = [0; 4];
    while input.read_exact(&mut size).is_ok() {
        let mut arena = vec![0; u32::from_le_bytes(size) as usize];
        input.read_exact(&mut arena).unwrap();
        let resolve = |a: u64| arena.get((a - 0x600000000) as usize..);
        let EpochLookup::Selected { members, epoch } =
            lookup_epoch(arena[..32].try_into().unwrap(), 77, resolve).unwrap()
        else {
            panic!()
        };
        let mut leaf = [0xa5; 24576];
        match build_in(members, resolve, &mut leaf, 0x600010000) {
            Ok(h) => {
                print!("418 {epoch} ");
                for b in h {
                    print!("{b:02x}");
                }
            }
            Err(Stop::DuplicateAssertion) => print!("assert"),
            Err(Stop::NeedsSplit) => print!("split"),
            Err(Stop::InvalidView) => panic!(),
        }
        print!(" ");
        for b in leaf {
            print!("{b:02x}");
        }
        println!();
    }
}
