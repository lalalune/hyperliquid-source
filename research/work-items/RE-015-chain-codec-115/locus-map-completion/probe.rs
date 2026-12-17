use chain::{locus::*, read_chain_field, ChainName};
use std::io::{self, Read};
fn main() {
    let mut data = vec![];
    io::stdin().read_to_end(&mut data).unwrap();
    for row in data.chunks_exact(24) {
        let mut slot = None;
        if let Some(chain) = ChainName::from_tag(row[1]) {
            let wire = format!(r#""chn": "{}"}}"#, chain.name());
            read_chain_field("chn", wire.as_bytes(), &mut 5, &mut Some(2), &mut slot).unwrap();
            assert_eq!(slot, Some(chain));
        }
        let flags = std::array::from_fn(|i| row[0] & (1 << i) != 0);
        match map_chain_prefix(flags, slot, row[0] & 32 != 0) {
            Err(message) => assert_eq!(message.as_bytes(), &row[2..21]),
            Ok(chain) => {
                let mut actual = [0xcc; 0xba0];
                store_chain(&mut actual, chain);
                let mut expected = [0xcc; 0xba0];
                expected[u16::from_le_bytes([row[21], row[22]]) as usize] = row[23];
                assert_eq!(actual, expected);
            }
        }
    }
}
