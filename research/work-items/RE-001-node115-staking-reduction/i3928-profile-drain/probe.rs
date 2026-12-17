use node115_staking_projection::profiles::{consume_profiles, ProfileSet};
use std::io::{self, Read};
fn main() {
    let mut buf = [0; 65536 + 64 + 16 + 32 + 40 + 2 * 12288];
    let mut input = io::stdin().lock();
    while input.read_exact(&mut buf).is_ok() {
        let (arena, buf) = buf.split_at(65536);
        let (records, buf) = buf.split_at(64);
        let words: [[u64; 4]; 2] = core::array::from_fn(|i| {
            core::array::from_fn(|j| {
                let off = i * 32 + j * 8;
                u64::from_le_bytes(records[off..off + 8].try_into().unwrap())
            })
        });
        let mut active = u64::from_le_bytes(buf[..8].try_into().unwrap());
        use node115_staking_projection::profiles::{submit::submit_epoch, DrainEvent::*};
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
                submit_epoch(
                    e,
                    payload,
                    |epoch, p, flag| {
                        assert!(flag);
                        print!("S{epoch}/");
                        for b in p {
                            print!("{b:02x}");
                        }
                        words
                    },
                    |event| {
                        event
                            .visit(arena, 0x600040000, |e| match e {
                                Item { node, level, index } => print!("I{node:x}/{level}/{index}"),
                                Release { address, bytes } => print!("R{address:x}/{bytes}"),
                            })
                            .unwrap()
                    },
                )
            },
            |e| print!("N{e}"),
            |a, n| print!("D{a:x}/{n}"),
        )
        .unwrap();
        println!("={result}/{active}");
    }
}
