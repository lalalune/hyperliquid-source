// SPDX-License-Identifier: MIT
//! Emit paired original and wire encodings for offline comparison.
#[path = "../src/wire.rs"]
mod wire;
use token_genesis_ser::tokgen::*;
use wire::WireGenesis;

fn main() {
    let mut octets = [0; 20];
    octets[1] = 0xab;
    octets[19] = 0x0f;
    let low = User(Address(H160(octets)));
    let high = User(Address(H160([255; 20])));
    let rows = [(high, Wei(128)), (low, Wei(127))];
    for (storage, user_balances) in [
        ("ring", L1Map::Ring(rows.into())),
        ("tree", L1Map::Tree(rows.into())),
    ] {
        let g = TokenGenesis {
            user_balances,
            existing_token_balances: L1Map::Ring([(Token(1), Wei(2))].into()),
            blacklist_users: [high, low].into(),
        };
        for (mode, bytes) in [
            ("baseline", ser_owned(&g)),
            ("compact", ser_owned(&WireGenesis(&g))),
            ("named", rmp_serde::to_vec_named(&WireGenesis(&g)).unwrap()),
        ] {
            print!("{storage} {mode} ");
            for b in bytes {
                print!("{b:02x}");
            }
            println!();
        }
    }
}
