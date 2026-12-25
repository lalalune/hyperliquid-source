//! #115 artifact authentication at 0x50da0e0. The two signature lists
//! cover the complete JSON value, including fields the node ignores.
use std::{collections::BTreeMap, fmt};

use net_utils::WireSignature;
use node115_abci::blake3::blake3_hash;
use node115_nested_certificate_decision::recover::{Secp256k1, recover_address};
use serde::de::{DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

mod envelope;
pub(crate) use envelope::Upload;

use super::GossipArtifact;
use crate::{Chain, NodeError, StateQuorum};

/// Inputs to the common cache/download verifier. Only the indexed payload
/// belongs in `payload`. Its parsed key order is significant.
pub struct SignedGossipArtifact<'a> {
    pub payload: &'a [u8],
    pub first: &'a [WireSignature],
    pub second: &'a [WireSignature],
}

impl SignedGossipArtifact<'_> {
    /// Cache reads supply no expected index. Downloads bind it to the
    /// announcement. Local and Sandbox startup bypass this routine.
    pub fn verify(
        &self,
        chain: Chain,
        expected: Option<u64>,
        curve: &impl Secp256k1,
    ) -> Result<GossipArtifact, NodeError> {
        self.verify_with(chain, expected, |signature, digest| {
            recover_address(curve, &signature.to_bytes(), digest).ok()
        })
    }

    /// The recovery callback must authenticate each row against the supplied
    /// digest. Both list decisions precede typed decoding (0x50da3f6).
    pub fn verify_with(
        &self,
        chain: Chain,
        expected: Option<u64>,
        recover: impl FnMut(&WireSignature, &[u8; 32]) -> Option<[u8; 20]>,
    ) -> Result<GossipArtifact, NodeError> {
        let value: OrderedJson = serde_json::from_slice(self.payload).map_err(json_error)?;
        authenticate(&value, self.first, self.second, chain, expected, recover)
    }
}

fn authenticate(
    value: &OrderedJson,
    first: &[WireSignature],
    second: &[WireSignature],
    chain: Chain,
    expected: Option<u64>,
    recover: impl FnMut(&WireSignature, &[u8; 32]) -> Option<[u8; 20]>,
) -> Result<GossipArtifact, NodeError> {
    let Indexed {
        hyperliquid_index: index,
        c: Content::NodeArtifact(NodePolicy { vts, hf, oqf }),
    } = authenticated(value, first, second, chain, recover)?;

    let rows = match vts {
        Signers::Object(map) => map.into_iter().collect(),
        Signers::Pairs(rows) => rows,
    };
    let mut signers = BTreeMap::new();
    for (key, value) in rows {
        if signers.insert(address(&key)?, address(&value)?).is_some() {
            return Err(NodeError::Config("duplicate key".into()));
        }
    }
    if let Some(expected) = expected
        && index != expected
    {
        return Err(NodeError::Config(format!(
            "invalid index: {index} != {expected}"
        )));
    }
    Ok(GossipArtifact {
        index,
        signers,
        fraction: hf,
        oqf,
    })
}

/// Both signer lists of the chain, then the typed content.
fn authenticated<C: DeserializeOwned>(
    value: &OrderedJson,
    first: &[WireSignature],
    second: &[WireSignature],
    chain: Chain,
    mut recover: impl FnMut(&WireSignature, &[u8; 32]) -> Option<[u8; 20]>,
) -> Result<Indexed<C>, NodeError> {
    let digest = blake3_hash(&serde_json::to_vec(value).map_err(json_error)?);
    for (list, error) in [
        (StateQuorum::Left(first), "invalid signatures (a)"),
        (StateQuorum::Right(second), "invalid signatures (b)"),
    ] {
        if !list
            .check_signatures(chain, |sig| recover(sig, &digest))
            .is_some_and(|result| result.has_quorum)
        {
            return Err(NodeError::Config(error.into()));
        }
    }
    serde_json::from_value(value.to_value()).map_err(json_error)
}

fn json_error(error: serde_json::Error) -> NodeError {
    NodeError::Config(error.to_string())
}

#[derive(Deserialize)]
struct Indexed<C> {
    hyperliquid_index: u64,
    c: C,
}

#[derive(Deserialize)]
enum Content {
    NodeArtifact(NodePolicy),
}

#[derive(Deserialize)]
struct NodePolicy {
    vts: Signers,
    hf: f64,
    oqf: Option<f64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Signers {
    Object(BTreeMap<String, String>),
    Pairs(Vec<(String, String)>),
}

// 0x4ef71b0 checks the byte length before 0x2eabce0 skips the four
// whitespace bytes in mask 0x100002600. Only complete pairs are written
// into the zeroed 20-byte destination.
fn address(text: &str) -> Result<[u8; 20], NodeError> {
    let invalid = || NodeError::Config("invalid artifact address".into());
    let raw = text.strip_prefix("0x").unwrap_or(text);
    if raw.len() != 40 {
        return Err(invalid());
    }
    let mut output = [0; 20];
    hex_bytes(raw, &mut output).ok_or_else(invalid)?;
    Ok(output)
}

// 0x2eabcf8 chooses the initial nibble from the raw byte count.
// Both fixed-size addresses and variable-size signature scalars use it.
fn hex_bytes(raw: &str, output: &mut [u8]) -> Option<usize> {
    let mut high = (raw.len() % 2 == 1).then_some(0);
    let mut pos = 0;
    for byte in raw.bytes() {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            b'\t' | b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        };
        if let Some(first) = high.take() {
            *output.get_mut(pos)? = first << 4 | digit;
            pos += 1;
        } else {
            high = Some(digit);
        }
    }
    Some(pos)
}

// 0x50a3d90 walks dense entries in stored order. The locked serde_json
// map sorts keys. Keep each object's order until after authentication.
enum OrderedJson {
    Scalar(serde_json::Value),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl OrderedJson {
    fn to_value(&self) -> serde_json::Value {
        match self {
            Self::Scalar(v) => v.clone(),
            Self::Array(rows) => rows.iter().map(Self::to_value).collect(),
            Self::Object(rows) => rows
                .iter()
                .map(|(k, v)| (k.clone(), v.to_value()))
                .collect(),
        }
    }
}

impl Serialize for OrderedJson {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Scalar(v) => v.serialize(s),
            Self::Array(rows) => s.collect_seq(rows),
            Self::Object(rows) => s.collect_map(rows.iter().map(|(k, v)| (k, v))),
        }
    }
}

impl<'de> Deserialize<'de> for OrderedJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(JsonVisitor)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = OrderedJson;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an artifact JSON value")
    }

    fn visit_unit<E>(self) -> Result<OrderedJson, E> {
        Ok(OrderedJson::Scalar(serde_json::Value::Null))
    }

    fn visit_bool<E>(self, v: bool) -> Result<OrderedJson, E> {
        Ok(OrderedJson::Scalar(v.into()))
    }

    fn visit_i64<E>(self, v: i64) -> Result<OrderedJson, E> {
        Ok(OrderedJson::Scalar(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<OrderedJson, E> {
        Ok(OrderedJson::Scalar(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<OrderedJson, E> {
        Ok(OrderedJson::Scalar(v.into()))
    }

    fn visit_str<E>(self, v: &str) -> Result<OrderedJson, E> {
        Ok(OrderedJson::Scalar(v.into()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<OrderedJson, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element()? {
            values.push(value);
        }
        Ok(OrderedJson::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<OrderedJson, A::Error> {
        let mut rows = Vec::new();
        let mut positions = BTreeMap::new();
        while let Some((key, value)) = map.next_entry::<String, OrderedJson>()? {
            let index = *positions.entry(key.clone()).or_insert(rows.len());
            if index == rows.len() {
                rows.push((key, value));
            } else {
                rows[index].1 = value;
            }
        }
        Ok(OrderedJson::Object(rows))
    }
}
