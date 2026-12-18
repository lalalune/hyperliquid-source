// SPDX-License-Identifier: MIT
use alt_state_decode::{
    votes::{ReferenceOracleScalar, UnvalidatedString},
    Address, Unvalidated, User,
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
    keep!(User, Unvalidated<u64>);
    keep!(Address, Unvalidated<u64>);
    keep!(Wrap<UnvalidatedString>, Unvalidated<u64>);
    keep!(UnvalidatedString, Unvalidated<u64>);
    keep!(Wrap<Wrap<UnvalidatedString>>, Unvalidated<u64>);
    keep!(UnvalidatedString, UnvalidatedString);
    keep!(Wrap<UnvalidatedString>, Wrap<UnvalidatedString>);
    keep!(ReferenceOracleScalar, UnvalidatedString);
    keep!(ReferenceOracleScalar, Wrap<UnvalidatedString>);
    keep!(Wrap<u64>, UnvalidatedString);
    type Text = UnvalidatedString;
    type Double = Wrap<Text>;
    type Triple = Wrap<Double>;
    keep!(Text, Double);
    keep!(Double, Text);
    keep!(ReferenceOracleScalar, Triple);
    keep!(ReferenceOracleScalar, String);
    keep!(Double, Triple);
    keep!(Triple, Double);
    keep!(Triple, Text);
    keep!(Triple, Triple);
    keep!(Double, String);
    keep!(Text, String);
    keep!(String, Text);
    keep!(String, Double);
    keep!(String, Triple);
    keep!(Text, Triple);
    keep!(Unvalidated<u64>, Double);
    keep!(Unvalidated<u64>, Triple);
}
