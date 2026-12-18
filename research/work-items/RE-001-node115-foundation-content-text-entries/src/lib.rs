// SPDX-License-Identifier: MIT
use alt_state_decode::{
    votes::{ReferenceOracleScalar, UnvalidatedString},
    Unvalidated, User,
};
use serde::{
    __private229::de::{Content, ContentDeserializer},
    Deserialize,
};
use small_map::SmallMap;
use std::hint::black_box;
#[derive(Deserialize, Eq, Ord, PartialOrd, PartialEq)]
struct Wrap<T>(T);
#[inline(never)]
pub fn exercise(data: &[u8]) {
    macro_rules! keep {
        ($k:ty,$v:ty) => {{
            type Changes = SmallMap<$k, $v>;
            let raw = black_box(Content::Bytes(data));
            drop(black_box(Changes::deserialize(ContentDeserializer::<
                serde_json::Error,
            >::new(raw))));
            let raw = black_box(Content::Bytes(data));
            drop(black_box(Changes::deserialize(ContentDeserializer::<
                rmp_serde::decode::Error,
            >::new(raw))));
        }};
    }
    type K = Wrap<Wrap<UnvalidatedString>>;
    type V = Wrap<Wrap<String>>;
    keep!(K, ReferenceOracleScalar);
    keep!(K, V);
    keep!(K, User);
    keep!(K, Unvalidated<u64>);
    keep!(User, V);
    keep!(Unvalidated<u64>, V);
    keep!(ReferenceOracleScalar, V);
    keep!(Wrap<User>, V);
    keep!(User, ReferenceOracleScalar);
    keep!(String, ReferenceOracleScalar);
    keep!(String, Unvalidated<u64>);
    keep!(String, User);
    keep!(ReferenceOracleScalar, String);
    keep!(User, String);
    keep!(Unvalidated<u64>, String);
}
