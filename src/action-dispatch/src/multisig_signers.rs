//! ConvertToMultiSigUser (53). The outer action contains a string.
//! Its JSON is parsed at 0x1d73960 before the exchange checks at 0x2c77bb0.
use crate::selection::{ActionView, DispatchError};
use action_wire::Address;
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::BTreeSet;
use std::fmt;

/// 0x1ee08e0 accepts the object or the two-field sequence. The three
/// spellings for the first field share the same duplicate-field check.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct MultiSigSigners {
    #[serde(
        rename = "authorizedUsers",
        alias = "au",
        alias = "authorized_users",
        deserialize_with = "users"
    )]
    pub authorized_users: BTreeSet<Address>,
    pub threshold: u64,
}

fn users<'de, D: Deserializer<'de>>(deserializer: D) -> Result<BTreeSet<Address>, D::Error> {
    struct Users;

    impl<'de> Visitor<'de> for Users {
        type Value = BTreeSet<Address>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an array of signer addresses")
        }

        fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
            let mut users = BTreeSet::new();
            while let Some(text) = seq.next_element::<String>()? {
                // 0x1e3320f uses the same zero-filled, fixed-width visitor
                // as the nonce record. Length is counted after JSON unescaping.
                let key = node115_nonce_key_decode::decode_key(text.as_bytes())
                    .map_err(|_| de::Error::custom("invalid signer address"))?;
                users.insert(key);
            }
            Ok(users)
        }
    }
    deserializer.deserialize_seq(Users)
}

pub(crate) fn decode(action: &ActionView<'_>) -> Result<Option<MultiSigSigners>, DispatchError> {
    let bytes = action.bounded_string(8, 1000)?;
    let text = std::str::from_utf8(bytes).map_err(|_| DispatchError::InvalidText(8))?;
    serde_json::from_str(text).map_err(|_| DispatchError::Rejected(0xc2))
}
