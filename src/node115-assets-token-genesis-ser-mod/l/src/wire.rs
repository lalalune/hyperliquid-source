// SPDX-License-Identifier: MIT
//! Borrowed MessagePack view of the node 115 TokenGenesis model.
//! Both occurrences of User use fixed-width address strings.
use serde::{Serialize, Serializer};
use token_genesis_ser::tokgen::{Address, L1Map, TokenGenesis, User, Wei, H160};

struct WireUser<'a>(&'a User);

impl Serialize for WireUser<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let User(Address(H160(bytes))) = self.0;
        let mut text = [0u8; 42];
        text[..2].copy_from_slice(b"0x");
        let digits = b"0123456789abcdef";
        for (pair, &byte) in text[2..].chunks_exact_mut(2).zip(bytes) {
            pair[0] = digits[usize::from(byte >> 4)];
            pair[1] = digits[usize::from(byte & 15)];
        }
        serializer.serialize_str(std::str::from_utf8(&text).expect("ASCII hex"))
    }
}

struct Balances<'a>(&'a L1Map<User, Wei>);

impl Serialize for Balances<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|(user, wei)| (WireUser(user), wei)))
    }
}

struct Blacklist<'a>(&'a std::collections::BTreeSet<User>);

impl Serialize for Blacklist<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(WireUser))
    }
}

pub struct WireGenesis<'a>(pub &'a TokenGenesis);

impl Serialize for WireGenesis<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut state = s.serialize_struct("TokenGenesis", 3)?;
        state.serialize_field("user_balances", &Balances(&self.0.user_balances))?;
        state.serialize_field("existing_token_balances", &self.0.existing_token_balances)?;
        state.serialize_field("blacklist_users", &Blacklist(&self.0.blacklist_users))?;
        state.end()
    }
}
