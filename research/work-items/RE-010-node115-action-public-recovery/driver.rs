//! Compare public signature vectors only. The digest and compact components
//! arrive on stdin so every input is exercised by the same linked function.
use ethers_core::types::U256;
use signing::{curve, Signature};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn decode<const N: usize>(value: &str) -> [u8; N] {
    assert_eq!(value.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&value[2 * i..2 * i + 2], 16).unwrap())
}

fn main() {
    // Preserve the payload of secp256k1 errors through the generic conversion.
    let bad = secp256k1::Parity::from_i32(std::hint::black_box(257)).unwrap_err();
    let error = signing::into_error(secp256k1::Error::InvalidParityValue(bad));
    assert_eq!(
        error.downcast::<secp256k1::Error>().unwrap(),
        secp256k1::Error::InvalidParityValue(bad)
    );
    assert_eq!(std::mem::size_of::<Signature>(), 72);
    assert_eq!(std::mem::offset_of!(Signature, v), 64);
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let (native, digest) = line.split_once(' ').unwrap();
        let raw = decode::<65>(native);
        let signature = Signature {
            r: U256::from_little_endian(&raw[..32]),
            s: U256::from_little_endian(&raw[32..64]),
            v: raw[64],
        };
        match curve(&signature, decode(digest)) {
            Ok(address) => println!("{address:x}"),
            Err(e) => match e.downcast_ref::<secp256k1::Error>() {
                Some(secp256k1::Error::InvalidRecoveryId) => println!("6"),
                Some(secp256k1::Error::InvalidSignature) => println!("3"),
                other => panic!("unexpected error {other:?}"),
            },
        }
    }
}
