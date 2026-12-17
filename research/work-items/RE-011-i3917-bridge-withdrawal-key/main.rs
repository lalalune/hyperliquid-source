use serde::Serialize;
use std::hint::black_box;
use votes::Address;

#[derive(Serialize)]
#[cfg(not(plain_nonce))]
struct Nonce(u64);
#[cfg(plain_nonce)]
type Nonce = u64;
#[cfg(not(plain_nonce))]
impl From<u64> for Nonce {
    fn from(n: u64) -> Self {
        Self(n)
    }
}

#[derive(Serialize)]
struct UserAndNonce {
    u: Address,
    n: Nonce,
}

fn main() {
    let keys = vec![black_box(UserAndNonce {
        u: Address([0; 20]),
        n: 0u64.into(),
    })];
    black_box(rmp_serde::to_vec_named(&keys).unwrap());
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmp_serde::Serializer;
    use std::mem::{offset_of, size_of};

    #[test]
    fn address_follows_nonce() {
        assert_eq!(
            (
                offset_of!(UserAndNonce, n),
                offset_of!(UserAndNonce, u),
                size_of::<UserAndNonce>()
            ),
            (0, 8, 32)
        );
    }

    #[test]
    fn map_and_pair_in_both_writer_modes() {
        for (nonce, bytes) in [
            (0u64, &[0][..]),
            (127, &[127]),
            (128, &[0xcc, 128]),
            (256, &[0xcd, 1, 0]),
            (u64::MAX, &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
        ] {
            let key = UserAndNonce {
                u: Address(std::array::from_fn(|i| i as u8)),
                n: Nonce::from(nonce),
            };
            let address = b"\xd9\x2a0x000102030405060708090a0b0c0d0e0f10111213";
            let map = [&b"\x82\xa1u"[..], address, b"\xa1n", bytes].concat();
            let pair = [&b"\x92"[..], address, bytes].concat();
            assert_eq!(rmp_serde::to_vec_named(&key).unwrap(), map);
            assert_eq!(rmp_serde::to_vec(&key).unwrap(), pair);
            let mut named = Serializer::new(Vec::new()).with_struct_map();
            let mut compact = Serializer::new(Vec::new());
            key.serialize(&mut named).unwrap();
            key.serialize(&mut compact).unwrap();
            assert_eq!(named.into_inner(), map);
            assert_eq!(compact.into_inner(), pair);
        }
    }
}
