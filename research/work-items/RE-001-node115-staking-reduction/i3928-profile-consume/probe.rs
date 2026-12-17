use node115_staking_projection::profiles::{consume_profiles, ProfileSet};
use std::io::{self, Read};
fn main() {
    let mut buf = [0; 16 + 32 + 40 + 2 * 12288];
    let mut input = io::stdin().lock();
    while input.read_exact(&mut buf).is_ok() {
        let mut active = u64::from_le_bytes(buf[..8].try_into().unwrap());
        let response = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let candidate = ProfileSet {
            fields: buf[16..48].try_into().unwrap(),
            arena: &buf[88..88 + 12288],
            base: 0x600020000,
        };
        let result = consume_profiles(
            candidate,
            buf[48..88].try_into().unwrap(),
            (&buf[88 + 12288..], 0x600010000),
            &mut active,
            &core::array::from_fn(|i| i as u8),
            |e, payload| {
                print!("S{e}/");
                for b in payload {
                    print!("{b:02x}");
                }
                response
            },
            |e| print!("N{e}"),
            |a, n| print!("D{a:x}/{n}"),
        )
        .unwrap();
        println!("={result}/{active}");
    }
}
