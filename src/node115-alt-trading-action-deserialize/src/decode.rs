//! Hand-written `Deserialize` impls beside the derived ones.
use crate::bytes::H160;
use crate::types::*;
use serde::de::{self, Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::collections::VecDeque;
use std::fmt;
use std::marker::PhantomData;

impl<K: Ord, V> L1Map<K, V> {
    /// Rows of 272 bytes and more keep a ring only when empty.
    const RING_ROWS: usize = if std::mem::size_of::<(K, V)>() >= 272 {
        0
    } else {
        64
    };

    /// Sort rows by key and reject duplicates.
    pub fn from_unique_rows(mut rows: Vec<(K, V)>) -> Option<Self> {
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        if rows.windows(2).any(|w| w[0].0 == w[1].0) {
            return None;
        }
        Some(Self::from_sorted_rows(rows))
    }

    fn from_sorted_rows(rows: Vec<(K, V)>) -> Self {
        if rows.len() > Self::RING_ROWS {
            Self::Tree(rows.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(rows);
            ring.shrink_to_fit();
            Self::Ring(ring)
        }
    }
}

/// serde's preallocation bound: at most 1 MiB of rows.
fn cautious<T>(hint: Option<usize>) -> usize {
    match std::mem::size_of::<T>() {
        0 => 0,
        size => std::cmp::min(hint.unwrap_or(0), (1024 * 1024) / size),
    }
}

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for L1Map<K, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Rows<K, V>(PhantomData<(K, V)>);
        impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Rows<K, V> {
            type Value = L1Map<K, V>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<L1Map<K, V>, A::Error> {
                let mut rows = Vec::with_capacity(cautious::<(K, V)>(a.size_hint()));
                while let Some(row) = a.next_element::<(K, V)>()? {
                    rows.push(row);
                }
                L1Map::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<L1Map<K, V>, A::Error> {
                let mut rows = Vec::with_capacity(cautious::<(K, V)>(a.size_hint()));
                while let Some(row) = a.next_entry::<K, V>()? {
                    rows.push(row);
                }
                L1Map::from_unique_rows(rows).ok_or_else(|| de::Error::custom("duplicate key"))
            }
        }
        if d.is_human_readable() {
            d.deserialize_any(Rows(PhantomData))
        } else {
            d.deserialize_seq(Rows(PhantomData))
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Plain<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        T::deserialize(d).map(Plain)
    }
}

impl<'de> Deserialize<'de> for ValidatorProfile {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let mut parts = text.split('-');
        let mut next = || {
            parts
                .next()
                .ok_or_else(|| D::Error::custom("invalid validator profile"))
        };
        let power = next()?.parse().map_err(D::Error::custom)?;
        let mut address = || {
            let mut bytes = [0; 20];
            const_hex::decode_to_slice(next()?, &mut bytes).map_err(D::Error::custom)?;
            Ok(Address(H160(bytes)))
        };
        let validator = address()?;
        let signer = address()?;
        if parts.next().is_some() {
            return Err(D::Error::custom("invalid validator profile"));
        }
        Ok(Self {
            power,
            validator,
            signer,
        })
    }
}

/// Reads a decimal with at most eight places.
pub fn scaled(text: &str) -> Result<u64, String> {
    let (whole, part) = text.split_once('.').unwrap_or((text, ""));
    if part.len() > 8 {
        return Err(format!("too many decimals: {text}"));
    }
    if !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid decimal: {text}"));
    }
    let whole: u64 = whole
        .parse()
        .map_err(|_| format!("invalid decimal: {text}"))?;
    let part: u64 = format!("{part:0<8}")
        .parse()
        .map_err(|_| format!("invalid decimal: {text}"))?;
    whole
        .checked_mul(100_000_000)
        .and_then(|scaled_whole| scaled_whole.checked_add(part))
        .ok_or_else(|| format!("invalid decimal: {text}"))
}

impl TryFrom<OrderWireSerde> for Order {
    type Error = String;
    fn try_from(wire: OrderWireSerde) -> Result<Self, String> {
        Ok(Self {
            asset: wire.a,
            is_buy: wire.b,
            limit_px: scaled(&wire.p)?,
            sz: scaled(&wire.s)?,
            reduce_only: wire.r,
            order_type: wire.t,
            cloid: wire.c,
        })
    }
}

impl TryFrom<TriggerWireSerde> for Trigger {
    type Error = String;
    fn try_from(wire: TriggerWireSerde) -> Result<Self, String> {
        Ok(Self {
            is_market: wire.is_market,
            trigger_px: scaled(&wire.trigger_px)?,
            tpsl: wire.tpsl,
        })
    }
}

impl TryFrom<TwapWireSerde> for Twap {
    type Error = String;
    fn try_from(wire: TwapWireSerde) -> Result<Self, String> {
        Ok(Self {
            asset: wire.a,
            is_buy: wire.b,
            sz: scaled(&wire.s)?,
            reduce_only: wire.r,
            minutes: wire.m.0,
            randomize: wire.t,
        })
    }
}

#[cfg(test)]
mod cautious_tests {
    use super::*;

    #[test]
    fn l1map_zero_sized_entries_do_not_divide_by_zero() {
        assert!(matches!(
            serde_json::from_str::<L1Map<(), ()>>("[]"),
            Ok(L1Map::Ring(rows)) if rows.is_empty()
        ));
        assert!(matches!(
            serde_json::from_str::<L1Map<(), ()>>("{}"),
            Ok(L1Map::Ring(rows)) if rows.is_empty()
        ));
        assert!(matches!(
            serde_json::from_str::<L1Map<(), ()>>("[[null,null]]"),
            Ok(L1Map::Ring(rows)) if rows == [((), ())]
        ));
    }
}
