use node115_staking_projection::profile_build::{Stop, build_in};
use node115_validator_epoch_ring::lookup_epoch;
use std::io::{self, Read};

fn main() {
    let mut input = io::stdin().lock();
    let mut size = [0; 4];
    while input.read_exact(&mut size).is_ok() {
        let mut query = [0; 8];
        let mut residue = [0; 8];
        input.read_exact(&mut query).unwrap();
        input.read_exact(&mut residue).unwrap();
        let mut data = vec![0; u32::from_le_bytes(size) as usize];
        input.read_exact(&mut data).unwrap();
        let resolve = |a: u64| data.get((a - 0x600000000) as usize..);
        let entry = lookup_epoch(
            data[..32].try_into().unwrap(),
            u64::from_le_bytes(query),
            resolve,
        )
        .unwrap();
        let mut output = [0xcd; 40];
        let mut arena = [0xa5; 12288];
        let result = entry.write_profiles(&mut output, residue, |members| {
            build_in(members, resolve, &mut arena, 0x600010000)
        });
        match result {
            Ok(()) => print!("return "),
            Err(Stop::DuplicateAssertion) => print!("assert "),
            other => panic!("{other:?}"),
        }
        for b in output.into_iter().chain(arena) {
            print!("{b:02x}");
        }
        println!();
    }
}
