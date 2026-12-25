// SPDX-License-Identifier: MIT
#[path = "../src/wire.rs"]
mod wire;

use token_genesis_ser::tokgen::*;
use wire::GenesisWire;

fn user(bytes: [u8; 20]) -> User {
    User(Address(H160(bytes)))
}

#[test]
fn two_user_routes() {
    let low = user([0; 20]);
    let high = user([255; 20]);
    let mixed = user([
        0x0a, 0xbc, 0xde, 0xf0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ]);
    let rows = [(high, Wei(u64::MAX)), (mixed, Wei(128)), (low, Wei(127))];
    for balances in [L1Map::Ring(rows.into()), L1Map::Tree(rows.into())] {
        let g = TokenGenesis {
            user_balances: balances,
            existing_token_balances: L1Map::Tree([(Token(1), Wei(2))].into()),
            blacklist_users: [high, low, high].into(),
        };
        let old = ser_owned(&g);
        assert_eq!(&old[..6], &[0x93, 0x93, 0x92, 0xdc, 0, 20]);
        let bytes = ser_owned(&GenesisWire(&g));
        assert_eq!(bytes, rmp_serde::to_vec(&GenesisWire(&g)).unwrap());
        assert_eq!(&bytes[..7], b"\x93\x93\x92\xd9\x2a0x");
        println!(
            "wire={}",
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
    }
}

#[test]
fn empty_and_set_header_transition() {
    for length in [0u8, 15, 16] {
        let g = TokenGenesis {
            user_balances: L1Map::Ring(Default::default()),
            existing_token_balances: L1Map::Ring(Default::default()),
            blacklist_users: (0..length).rev().map(|i| user([i; 20])).collect(),
        };
        let bytes = ser_owned(&GenesisWire(&g));
        let mut expected = vec![0x93, 0x90, 0x90];
        if length < 16 {
            expected.push(0x90 + length);
        } else {
            expected.extend([0xdc, 0, 16]);
        }
        for i in 0..length {
            expected.extend(b"\xd9\x2a0x");
            expected.extend(format!("{i:02x}").repeat(20).bytes());
        }
        assert_eq!(bytes, expected);
    }
}
