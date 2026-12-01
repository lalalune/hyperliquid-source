//! Typed, offline projection of an indexed NodeMetadata document.
use serde::{Deserialize, Deserializer, de};
use std::io::Read;

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct NodeMetadata {
    pub hv: u64,
    #[serde(deserialize_with = "read_hex32")]
    pub bh: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub struct IndexedNodeMetadata {
    pub index: u64,
    pub metadata: NodeMetadata,
}

impl IndexedNodeMetadata {
    /// Read the indexed fields from the public metadata document. This projects
    /// ordinary hex text and does not authenticate the envelope's signatures.
    pub fn from_reader(reader: impl Read) -> serde_json::Result<Self> {
        #[derive(Deserialize)]
        struct Envelope {
            hvs: Header,
        }
        #[derive(Deserialize)]
        struct Header {
            hyperliquid_index: u64,
            c: Content,
        }
        #[derive(Deserialize)]
        enum Content {
            NodeMetadata(NodeMetadata),
        }

        let envelope: Envelope = serde_json::from_reader(reader)?;
        let Content::NodeMetadata(metadata) = envelope.hvs.c;
        Ok(Self {
            index: envelope.hvs.hyperliquid_index,
            metadata,
        })
    }
}

fn read_hex32<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
    let text = String::deserialize(deserializer)?;
    let digits = text.strip_prefix("0x").unwrap_or(&text);
    if digits.len() != 64 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(de::Error::custom("bh requires 64 hexadecimal digits"));
    }
    let mut bytes = [0; 32];
    for (out, pair) in bytes.iter_mut().zip(digits.as_bytes().chunks_exact(2)) {
        let pair = std::str::from_utf8(pair).map_err(de::Error::custom)?;
        *out = u8::from_str_radix(pair, 16).map_err(de::Error::custom)?;
    }
    Ok(bytes)
}
