use bincode_fork::*;
use std::collections::{BTreeMap, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod bytes {
    use super::*;
    pub fn read<D: Decoder>(d: &mut D) -> Result<[u8; 32], DecodeError> {
        d.claim_bytes_read(32)?;
        let mut b = [0; 32];
        d.reader().read(&mut b)?;
        Ok(b)
    }
}
#[inline(never)]
fn read_array<D: Decoder>(d: &mut D) -> Result<[u8; 32], DecodeError> {
    d.claim_bytes_read(32)?;
    let mut buf = [0; 32];
    d.reader().read(&mut buf)?;
    Ok(buf)
}
mod digest {
    use super::*;
    pub struct Digest(pub [u8; 32]);
    impl Decode for Digest {
        #[inline(never)]
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            Ok(Self(read_array(d)?))
        }
    }
}
use digest::Digest;
#[inline(never)]
fn group<D: Decoder>(d: &mut D) -> Result<[u64; 4], DecodeError> {
    d.claim_container_read::<u64>(4)?;
    let mut words = [0; 4];
    for w in &mut words {
        d.unclaim_bytes_read(8);
        *w = Decode::decode(d)?;
    }
    Ok(words)
}
mod raw {
    use super::*;
    pub struct Signature(pub [u64; 4], pub [u64; 4], pub u8);
    impl Decode for Signature {
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            Ok(Self(group(d)?, group(d)?, Decode::decode(d)?))
        }
    }
}
pub struct Sig(pub raw::Signature);
impl Decode for Sig {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        let x = raw::Signature::decode(d)?;
        Ok(Self(raw::Signature(x.0, x.1, x.2)))
    }
}
type Key = [u8; 20];
pub enum Map {
    Small(VecDeque<(Key, Sig)>),
    Large(BTreeMap<Key, Sig>),
}
pub struct Proof<T>(pub Digest, pub T, pub T);
impl Decode for Proof<Map> {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        fn map<D: Decoder>(d: &mut D) -> Result<Map, DecodeError> {
            let mut rows = decode_vec_with(d, |d| {
                let mut key = [0; 20];
                d.claim_bytes_read(20)?;
                d.reader().read(&mut key)?;
                Ok((key, Sig(raw::Signature::decode(d)?)))
            })?;
            rows.sort_by_key(|r| r.0);
            rows.dedup_by(|a, b| {
                if a.0 == b.0 {
                    std::mem::swap(a, b);
                    true
                } else {
                    false
                }
            });
            Ok(if rows.len() > 64 {
                Map::Large(rows.into_iter().collect())
            } else {
                {
                    let mut small = VecDeque::from(rows);
                    small.shrink_to_fit();
                    Map::Small(small)
                }
            })
        }
        Ok(Self(Digest::decode(d)?, map(d)?, map(d)?))
    }
}
mod small {
    use super::*;
    impl Decode for Proof<Vec<Sig>> {
        fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
            Ok(Self(
                Digest(bytes::read(d)?),
                decode_vec_with(d, Sig::decode)?,
                decode_vec_with(d, Sig::decode)?,
            ))
        }
    }
}
mod array {
    use super::*;
    pub fn read<D: Decoder>(d: &mut D) -> Result<[msg::S; 3], DecodeError> {
        Ok([msg::S::decode(d)?, msg::S::decode(d)?, msg::S::decode(d)?])
    }
}

pub fn read_box<D: Decoder>(d: &mut D) -> Result<Box<[msg::S; 3]>, DecodeError> {
    let t = array::read(d)?;
    Ok(Box::new(t))
}
fn hash<D: Decoder>(d: &mut D) -> Result<Digest, DecodeError> {
    Ok(Digest(bytes::read(d)?))
}
pub enum GreetingHash {
    Signatures(Proof<Vec<Sig>>, Digest),
    Maps(Proof<Map>, Digest),
    Fixed(Box<[msg::S; 3]>),
}
impl Decode for GreetingHash {
    #[inline(never)]
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        match u32::decode(d)? {
            0 => Ok(Self::Signatures(Decode::decode(d)?, Digest::decode(d)?)),
            1 => Ok(Self::Maps(Decode::decode(d)?, hash(d)?)),
            2 => Ok(Self::Fixed(read_box(d)?)),
            found => Err(DecodeError::UnexpectedVariant {
                type_name: "GreetingHash",
                allowed: &AllowedEnumVariants::Range { min: 0, max: 2 },
                found,
            }),
        }
    }
}
