use node115_staking_projection::profiles::vote::store::quorum::{weighted::ring_quorum, Selected};
use node115_staking_weight_comparison::exceeds_threshold;
use std::io::{self, Read};
fn main() {
    let mut data = [0; 8192];
    let mut input = io::stdin().lock();
    while input.read_exact(&mut data).is_ok() {
        let n = data[144] as u64;
        let selected = Selected::Tree {
            root: 0x600000100,
            height: 0,
            count: n,
        };
        let out = ring_quorum(
            data[72..120].try_into().unwrap(),
            selected,
            |p| data.get(p.checked_sub(0x600000000)? as usize..),
            |rows, keys| {
                for (k, v) in rows {
                    for b in k.iter().chain(v.to_le_bytes().iter()) {
                        print!("{b:02x}")
                    }
                }
                exceeds_threshold(rows, keys)
            },
        );
        match out {
            Some(bit) => println!("/{}", bit as u8),
            None => println!("invalid"),
        }
    }
}
