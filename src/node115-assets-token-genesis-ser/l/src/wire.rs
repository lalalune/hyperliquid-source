// SPDX-License-Identifier: MIT
//! Borrowed #115 wire view for the pinned TokenGenesis reconstruction.
use serde::{ser::SerializeStruct, Serialize, Serializer};
use std::collections::BTreeSet;
use token_genesis_ser::tokgen::{Address, L1Map, TokenGenesis, User, Wei, H160};

pub struct GenesisWire<'a>(pub &'a TokenGenesis);

struct UserText<'a>(&'a User);

impl Serialize for UserText<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let User(Address(H160(bytes))) = self.0;
        let mut text = [0u8; 42];
        text[..2].copy_from_slice(b"0x");
        let digits = b"0123456789abcdef";
        for (pair, &byte) in text[2..].chunks_exact_mut(2).zip(bytes) {
            pair[0] = digits[usize::from(byte >> 4)];
            pair[1] = digits[usize::from(byte & 15)];
        }
        serializer.serialize_str(std::str::from_utf8(&text).expect("ASCII hex digits"))
    }
}

struct Balances<'a>(&'a L1Map<User, Wei>);

impl Serialize for Balances<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|(u, w)| (UserText(u), w)))
    }
}

struct Blacklist<'a>(&'a BTreeSet<User>);

impl Serialize for Blacklist<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(UserText))
    }
}

impl Serialize for GenesisWire<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut fields = serializer.serialize_struct("TokenGenesis", 3)?;
        fields.serialize_field("user_balances", &Balances(&self.0.user_balances))?;
        fields.serialize_field("existing_token_balances", &self.0.existing_token_balances)?;
        fields.serialize_field("blacklist_users", &Blacklist(&self.0.blacklist_users))?;
        fields.end()
    }
}
