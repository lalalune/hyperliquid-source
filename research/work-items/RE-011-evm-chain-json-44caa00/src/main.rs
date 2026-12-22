// MIT. Pretty JSON specialization for the destination_chain_id newtype.
use serde::Serialize;
use std::hint::black_box;

pub struct Chain(pub u32);

impl Serialize for Chain {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_struct("Chain", &self.0)
    }
}

#[derive(Serialize)]
struct Route {
    destination_chain_id: Chain,
    nonce: u64,
}

fn main() {
    let mut items = Vec::new();
    items.push(Route {
        destination_chain_id: Chain(black_box(1)),
        nonce: 0,
    });
    items.reserve(black_box(2));
    let item = black_box(items.pop().unwrap());
    let mut out = Vec::new();
    let mut ser = serde_json::Serializer::pretty(&mut out);
    black_box(item.serialize(&mut ser)).unwrap();
    black_box(item.destination_chain_id.serialize(&mut ser)).unwrap();
    black_box(out);
}

#[test]
fn decimal_boundaries() {
    for value in [
        0,
        1,
        9,
        10,
        99,
        100,
        9999,
        10000,
        99_999_999,
        100_000_000,
        u32::MAX,
    ] {
        for remaining in [0, 1, 2, 9, 10] {
            let mut output = Vec::with_capacity(32);
            let prefix = output.capacity() - remaining;
            output.resize(prefix, b' ');
            let mut serializer = serde_json::Serializer::pretty(&mut output);
            Chain(value).serialize(&mut serializer).unwrap();
            assert!(output[..prefix].iter().all(|b| *b == b' '));
            assert_eq!(&output[prefix..], value.to_string().as_bytes());
        }
    }
}
