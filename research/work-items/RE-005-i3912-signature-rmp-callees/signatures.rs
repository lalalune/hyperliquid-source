// RE-005 #3912. Independent inputs to the two #115 collection paths.
#![forbid(unsafe_code)]
use ethers_core::types::U256;
use serde::Serialize;
use std::io::{self, Read, Write};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
#[cfg_attr(collection, derive(Serialize))]
struct Signature {
    r: U256,
    s: U256,
    v: u8,
}

#[cfg(collection)]
#[derive(Serialize)]
struct UnvalidatedCollection(Vec<Signature>);

#[cfg(not(collection))]
impl Serialize for Signature {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut fields = serializer.serialize_struct("Signature", 3)?;
        fields.serialize_field("r", &self.r)?;
        fields.serialize_field("s", &self.s)?;
        fields.serialize_field("v", &self.v)?;
        fields.end()
    }
}

#[inline(never)]
fn encode(records: Vec<Signature>, named: bool) -> Vec<u8> {
    #[cfg(collection)]
    let value = &UnvalidatedCollection(records);
    #[cfg(not(collection))]
    let value = records.as_slice();
    if named {
        rmp_serde::to_vec_named(value).unwrap()
    } else {
        rmp_serde::to_vec(value).unwrap()
    }
}

fn main() -> io::Result<()> {
    assert_eq!(std::mem::size_of::<Signature>(), 72);
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut count = [0];
    while input.read(&mut count)? != 0 {
        let mut named = [0];
        input.read_exact(&mut named)?;
        let mut records = Vec::with_capacity(count[0].into());
        for _ in 0..count[0] {
            let mut bytes = [0; 65];
            input.read_exact(&mut bytes)?;
            records.push(Signature {
                r: U256::from_little_endian(&bytes[..32]),
                s: U256::from_little_endian(&bytes[32..64]),
                v: bytes[64],
            });
        }
        let wire = encode(records, named[0] != 0);
        output.write_all(&u32::try_from(wire.len()).unwrap().to_le_bytes())?;
        output.write_all(&wire)?;
    }
    Ok(())
}
