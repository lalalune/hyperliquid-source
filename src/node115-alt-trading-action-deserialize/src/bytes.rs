//! Fixed-size values read from hexadecimal text or bytes, like impl-serde and alloy.
//! The visitor follows RE-002-node115-deps-wave-content.
use serde::de::{self, Deserialize, Deserializer, SeqAccess, Visitor};
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H128(pub [u8; 16]);
impl<'de> Deserialize<'de> for H128 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 16];
        d.deserialize_str(HexBytes {
            len: ExpectedLen::Exact(&mut bytes),
        })?;
        Ok(H128(bytes))
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H160(pub [u8; 20]);
/// Accepted byte lengths of a hex string or byte sequence, with the output buffer.
enum ExpectedLen<'a> {
    Exact(&'a mut [u8]),
    Between(usize, &'a mut [u8]),
}
impl fmt::Display for ExpectedLen<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(b) => write!(f, "length of {}", b.len() * 2),
            Self::Between(min, b) => write!(f, "length between ({}; {}]", min * 2, b.len() * 2),
        }
    }
}
struct HexBytes<'a> {
    len: ExpectedLen<'a>,
}
impl<'de> Visitor<'de> for HexBytes<'_> {
    type Value = usize;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a (both 0x-prefixed or not) hex string or byte array containing {} bytes",
            self.len
        )
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<usize, E> {
        let v = v.strip_prefix("0x").unwrap_or(v).as_bytes();
        let ok = match &self.len {
            ExpectedLen::Exact(b) => v.len() == 2 * b.len(),
            ExpectedLen::Between(min, b) => v.len() <= 2 * b.len() && v.len() > 2 * min,
        };
        if !ok {
            return Err(E::invalid_length(v.len(), &self));
        }
        let out = match self.len {
            ExpectedLen::Exact(b) | ExpectedLen::Between(_, b) => b,
        };
        let mut modulus = v.len() % 2;
        let mut buf = 0u8;
        let mut pos = 0usize;
        for &c in v {
            let nibble = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(E::custom("invalid hex")),
            };
            buf = (buf << 4) | nibble;
            modulus += 1;
            if modulus == 2 {
                modulus = 0;
                out[pos] = buf;
                pos += 1;
                buf = 0;
            }
        }
        Ok(pos)
    }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<usize, E> {
        let ok = match &self.len {
            ExpectedLen::Exact(b) => v.len() == b.len(),
            ExpectedLen::Between(min, b) => v.len() <= b.len() && v.len() > *min,
        };
        if !ok {
            return Err(E::invalid_length(v.len(), &self));
        }
        match self.len {
            ExpectedLen::Exact(b) | ExpectedLen::Between(_, b) => b[..v.len()].copy_from_slice(v),
        }
        Ok(v.len())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<usize, A::Error> {
        let mut v = Vec::new();
        while let Some(b) = s.next_element::<u8>()? {
            v.push(b);
        }
        self.visit_bytes(&v)
    }
}
impl<'de> Deserialize<'de> for H160 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 20];
        d.deserialize_str(HexBytes {
            len: ExpectedLen::Exact(&mut bytes),
        })?;
        Ok(H160(bytes))
    }
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct H256(pub [u8; 32]);
impl<'de> Deserialize<'de> for H256 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 32];
        d.deserialize_str(HexBytes {
            len: ExpectedLen::Exact(&mut bytes),
        })?;
        Ok(H256(bytes))
    }
}

/// 256-bit integer read like `impl-serde`: up to 32 big-endian bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U256(pub alt_u256::U256);
fn deserialize_check_len<'a, 'de, D: Deserializer<'de>>(
    d: D,
    len: ExpectedLen<'a>,
) -> Result<usize, D::Error> {
    d.deserialize_str(HexBytes { len })
}
impl<'de> Deserialize<'de> for U256 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut bytes = [0; 32];
        let wrote = deserialize_check_len(d, ExpectedLen::Between(0, &mut bytes))?;
        Ok(U256(bytes[0..wrote].into()))
    }
}

/// Byte string in a shared buffer: hexadecimal text or raw bytes, read like the Bytes of alloy-primitives 1.7.3.
#[derive(Clone, PartialEq, Eq)]
pub struct EvmBytes(pub ::bytes::Bytes);
impl<'de> Deserialize<'de> for EvmBytes {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct BytesVisitor;
        impl<'de> Visitor<'de> for BytesVisitor {
            type Value = EvmBytes;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a variable number of bytes represented as a hex string, an array of u8, or raw bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<EvmBytes, E> {
                Ok(EvmBytes(v.to_vec().into()))
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<EvmBytes, E> {
                Ok(EvmBytes(v.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<EvmBytes, A::Error> {
                let mut bytes = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(byte) = seq.next_element()? {
                    bytes.push(byte);
                }
                Ok(EvmBytes(bytes.into()))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<EvmBytes, E> {
                const_hex::decode(v)
                    .map_err(|_| de::Error::invalid_value(de::Unexpected::Str(v), &"a valid hex string"))
                    .map(|v| EvmBytes(v.into()))
            }
        }
        if d.is_human_readable() {
            d.deserialize_any(BytesVisitor)
        } else {
            d.deserialize_byte_buf(BytesVisitor)
        }
    }
}
