// SPDX-License-Identifier: MIT
use serde::{de::IgnoredAny, Deserialize};
#[inline(never)]
pub fn skip(input: &[u8]) -> Result<IgnoredAny, rmp_serde::decode::Error> {
    IgnoredAny::deserialize(&mut rmp_serde::Deserializer::from_read_ref(input))
}
