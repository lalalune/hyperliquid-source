// MIT. Projection for count == 1 after earlier checks, excluding duplicate scan.
use node115_token_id::{digest, preimage, token_id, TokenSpec};
use permutation::permute;

fn second(name: &[u8], sz: u8, wei: u8) -> Option<Vec<u8>> {
    if sz > 5 || wei < sz + 5 || name != b"PURR" {
        return None;
    }
    let mut msg = b"\x92\x83\xa4name\xa4PURR\xaaszDecimals".to_vec();
    msg.push(sz);
    msg.extend_from_slice(b"\xabweiDecimals");
    if wei >= 128 {
        msg.push(0xcc);
    }
    msg.extend([wei, 1]);
    Some(msg)
}

fn main() {
    for bad in [b"PUR".as_slice(), b"PURRX", b"PURr", b"HYPE"] {
        assert!(second(bad, 0, 5).is_none());
    }
    for sz in 0..=255 {
        for wei in 0..=255 {
            let Some(msg) = second(b"PURR", sz, wei) else {
                continue;
            };
            let spec = TokenSpec {
                name: "PURR",
                sz_decimals: sz,
                wei_decimals: wei,
            };
            assert_eq!(msg, preimage(&spec, 1).unwrap());
            let mut state = [0u64; 25];
            for (i, &byte) in msg.iter().enumerate() {
                state[i / 8] |= u64::from(byte) << ((i % 8) * 8);
            }
            state[msg.len() / 8] ^= 1 << ((msg.len() % 8) * 8);
            state[16] ^= 1 << 63;
            permute(&mut state);
            let bytes: Vec<_> = state[..4].iter().flat_map(|v| v.to_le_bytes()).collect();
            assert_eq!(bytes[..], digest(&spec, 1).unwrap());
            assert_eq!(bytes[..16], token_id(&spec, 1).unwrap());
            let id = u128::from_be_bytes(bytes[..16].try_into().unwrap());
            println!("{sz} {wei} {} {id:032x}", msg.len());
        }
    }
}
