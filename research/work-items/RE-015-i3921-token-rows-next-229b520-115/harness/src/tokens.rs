//! Names and address sets of listed tokens.
/// Key of the two sets of a token row. `key20` is the earlier 20-byte reading, kept as the control of control.py.
#[cfg(not(feature = "key20"))]
pub type Key = u64;
#[cfg(feature = "key20")]
pub type Key = crate::Address;
use indexmap::IndexMap;
use std::collections::BTreeSet;

pub struct Token {
    pub name: String,
    pub full_name: String,
    pub decimals: u64,
    pub deployers: BTreeSet<Key>,
    pub freezers: BTreeSet<Key>,
}

pub struct TokenOut {
    pub name: String,
    pub full_name: String,
    pub index: u64,
    pub decimals: u64,
    pub deployers: BTreeSet<Key>,
    pub freezers: BTreeSet<Key>,
}

pub fn listed(tokens: &IndexMap<u64, Token>) -> Vec<TokenOut> {
    tokens
        .iter()
        .map(|(index, t)| TokenOut {
            name: t.name.clone(),
            full_name: t.full_name.clone(),
            index: *index,
            decimals: t.decimals,
            deployers: t.deployers.clone(),
            freezers: t.freezers.clone(),
        })
        .collect()
}
