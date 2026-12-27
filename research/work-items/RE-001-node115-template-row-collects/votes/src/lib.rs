//! The in-place collect over rows with two sets. Only what #115 0x3d3a930 shows is modelled; every name is a stand-in.
#![allow(dead_code)]
mod jem;
mod l1_map;
use l1_map::L1Map;
use std::collections::BTreeMap;

include!("tags.rs");

pub type Key = [u64; 8];
pub struct Votes { pub hashes: L1Map<[u8; 32], ()>, pub users: L1Map<[u8; 20], ()>, pub rest: Rest }
pub struct Rest(pub [u64; 4]);
#[unsafe(no_mangle)]
pub fn totals(rows: Vec<(Key, Votes)>) -> Vec<(Key, Rest)> { rows.into_iter().map(|(k, v)| (k, v.rest)).collect() }

/// Other users of the same types. They decide how rustc divides the crate into codegen units and which releases it inlines.
#[unsafe(no_mangle)]
pub fn codes(errors: Vec<Error>) -> Vec<bool> { errors.into_iter().map(|e| matches!(e, Error::E176)).collect() }
#[unsafe(no_mangle)]
pub fn keys(rows: Vec<(Key, Votes)>) -> Vec<Key> { rows.into_iter().map(|(k, _)| k).collect() }
#[unsafe(no_mangle)]
pub fn hashes(t: BTreeMap<[u8; 32], ()>) -> Vec<([u8; 32], ())> { t.into_iter().collect() }
#[unsafe(no_mangle)]
pub fn users(t: BTreeMap<[u8; 20], ()>) -> Vec<([u8; 20], ())> { t.into_iter().collect() }
