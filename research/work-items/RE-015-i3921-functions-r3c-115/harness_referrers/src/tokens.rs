//! Names and address sets of listed tokens.
use crate::Address;
use indexmap::IndexMap;
use std::collections::BTreeSet;

pub struct Token {
    pub name: String,
    pub full_name: String,
    pub decimals: u64,
    pub deployers: BTreeSet<Address>,
    pub freezers: BTreeSet<Address>,
}

pub struct TokenOut {
    pub name: String,
    pub full_name: String,
    pub index: u64,
    pub decimals: u64,
    pub deployers: BTreeSet<Address>,
    pub freezers: BTreeSet<Address>,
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
