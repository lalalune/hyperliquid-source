//! JSON response reader at #115 0x5258780. The three fields are also
//! accepted in declaration order as a sequence (0x5264713).
use net_utils::WireSignature;
use node115_nested_certificate_decision::recover::{Secp256k1, recover_address};
use serde::de::{DeserializeOwned, Error};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{Indexed, OrderedJson, authenticate, authenticated, hex_bytes, json_error};
use crate::{Chain, GossipArtifact, NodeError};

#[derive(Deserialize, Serialize)]
pub(crate) struct Upload {
    hvs: OrderedJson,
    #[serde(deserialize_with = "signatures", serialize_with = "write_signatures")]
    a: Vec<WireSignature>,
    #[serde(deserialize_with = "signatures", serialize_with = "write_signatures")]
    b: Vec<WireSignature>,
}

#[derive(Deserialize)]
struct Row {
    #[serde(deserialize_with = "scalar")]
    r: [u8; 32],
    #[serde(deserialize_with = "scalar")]
    s: [u8; 32],
    v: u8,
}

fn scalar<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
    let text = String::deserialize(d)?;
    let raw = text.strip_prefix("0x").unwrap_or(&text);
    if raw.is_empty() || raw.len() > 64 {
        return Err(D::Error::custom("invalid signature scalar length"));
    }
    // 0x52688b4 pads the decoded count at the left. The word swaps
    // then put the least significant limb first in the 72-byte row.
    let mut result = [0; 32];
    let n =
        hex_bytes(raw, &mut result).ok_or_else(|| D::Error::custom("invalid signature scalar"))?;
    result[..n].reverse();
    Ok(result)
}

fn signatures<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<WireSignature>, D::Error> {
    let rows = Vec::<Row>::deserialize(d)?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let mut bytes = [0; 65];
            bytes[..32].copy_from_slice(&row.r);
            bytes[32..64].copy_from_slice(&row.s);
            bytes[64] = row.v;
            WireSignature::from_bytes(bytes)
        })
        .collect())
}

// INFERRED #115 RE-012-peer-ingress. Authenticate the same input consumed by
// the typed reader. The signed version is distinct from the artifact index.
impl crate::artifact::IndexedNodeMetadata {
    pub fn from_signed_json(
        bytes: &[u8],
        chain: Chain,
        expected_index: u64,
        curve: &impl Secp256k1,
    ) -> Result<Self, NodeError> {
        if !matches!(chain, Chain::Testnet | Chain::Mainnet) {
            return Err(NodeError::Config("metadata requires a public chain".into()));
        }
        if bytes.len() > 64 * 1024 {
            return Err(NodeError::Config("node metadata exceeds 64 KiB".into()));
        }
        let upload: Upload = serde_json::from_slice(bytes).map_err(json_error)?;
        #[derive(Deserialize)]
        enum Content {
            NodeMetadata(crate::artifact::NodeMetadata),
        }
        let (index, Content::NodeMetadata(metadata)) = upload.indexed(chain, |sig, digest| {
            recover_address(curve, &sig.to_bytes(), digest).ok()
        })?;
        let doc = Self { index, metadata };
        if doc.index != expected_index {
            return Err(NodeError::Config(format!(
                "invalid index: {} != {expected_index}", doc.index
            )));
        }
        Ok(doc)
    }
}

impl GossipArtifact {
    /// Decode a complete signed download. The announced index is required
    /// by the caller at 0x50d9ade. Only the hvs value is signed.
    pub fn from_signed_json(
        bytes: &[u8],
        chain: Chain,
        announced: u64,
        curve: &impl Secp256k1,
    ) -> Result<Self, NodeError> {
        Self::from_signed_json_with(bytes, chain, announced, |signature, digest| {
            recover_address(curve, &signature.to_bytes(), digest).ok()
        })
    }

    /// The recovery callback must authenticate each row against the digest.
    /// The entire envelope must parse before any recovery is attempted.
    pub fn from_signed_json_with(
        bytes: &[u8],
        chain: Chain,
        announced: u64,
        recover: impl FnMut(&WireSignature, &[u8; 32]) -> Option<[u8; 20]>,
    ) -> Result<Self, NodeError> {
        // 0x15368b7 validates the entire output, including ignored fields.
        // 0x150caf0 trims Unicode whitespace before the JSON reader.
        let text = std::str::from_utf8(bytes).map_err(|err| NodeError::Config(err.to_string()))?;
        Upload::parse(text.trim())?.verify(chain, Some(announced), recover)
    }
}

// 0x53d7610 emits r, s and v in that order. Each 256-bit scalar is
// written with a lowercase prefix and the minimum number of digits.
fn scalar_text(limbs: &[u64]) -> String {
    use std::fmt::Write;

    let mut words = limbs.iter().rev().skip_while(|&&word| word == 0);
    let Some(top) = words.next() else {
        return String::from("0x0");
    };
    let mut text = format!("0x{top:x}");
    for word in words {
        write!(&mut text, "{word:016x}").unwrap();
    }
    text
}

fn write_signatures<S: Serializer>(rows: &[WireSignature], s: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Formatted {
        r: String,
        s: String,
        v: u8,
    }
    s.collect_seq(rows.iter().map(|row| Formatted {
        r: scalar_text(&row.limbs[..4]),
        s: scalar_text(&row.limbs[4..]),
        v: row.recovery,
    }))
}

impl Upload {
    pub(crate) fn parse(text: &str) -> Result<Self, NodeError> {
        serde_json::from_str(text).map_err(json_error)
    }

    pub(in crate::artifact) fn verify(
        &self,
        chain: Chain,
        expected: Option<u64>,
        recover: impl FnMut(&WireSignature, &[u8; 32]) -> Option<[u8; 20]>,
    ) -> Result<GossipArtifact, NodeError> {
        authenticate(&self.hvs, &self.a, &self.b, chain, expected, recover)
    }

    /// The index and the content of any other signed upload. The caller compares
    /// the index, after the typed read as #115 does.
    pub(crate) fn indexed<C: DeserializeOwned>(
        &self,
        chain: Chain,
        recover: impl FnMut(&WireSignature, &[u8; 32]) -> Option<[u8; 20]>,
    ) -> Result<(u64, C), NodeError> {
        let Indexed { hyperliquid_index, c } =
            authenticated(&self.hvs, &self.a, &self.b, chain, recover)?;
        Ok((hyperliquid_index, c))
    }

    /// The JSON cache uses the two-space formatter at 0x50de6a6. The
    /// signature digest always uses the separate compact representation.
    pub(in crate::artifact) fn cache_json(&self) -> Result<String, NodeError> {
        serde_json::to_string_pretty(self).map_err(json_error)
    }
}
