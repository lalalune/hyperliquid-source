// SPDX-License-Identifier: MIT
// Independent layout probes, not recovered nominal application types.
use std::collections::BTreeMap;
#[repr(C)]
pub struct Plain { pub words: [u64; 16] }
#[repr(C)]
pub struct Niche { pub flag: bool, pub bytes: [u8; 7], pub words: [u64; 15] }
#[repr(C)]
pub struct Owned { pub flag: bool, pub bytes: [u8; 39], pub a: Vec<[u64; 4]>, pub b: Vec<[u64; 3]>, pub words: [u64; 5] }
const _: () = assert!(size_of::<Plain>() == 128 && size_of::<Niche>() == 128 && size_of::<Owned>() == 128);
#[unsafe(no_mangle)]
pub fn collect_plain(v: Vec<(u64, Plain)>) -> BTreeMap<u64, Plain> { v.into_iter().collect() }
#[unsafe(no_mangle)]
pub fn collect_niche(v: Vec<(u64, Niche)>) -> BTreeMap<u64, Niche> { v.into_iter().collect() }
#[unsafe(no_mangle)]
pub fn collect_owned(v: Vec<(u64, Owned)>) -> BTreeMap<u64, Owned> { v.into_iter().collect() }
#[unsafe(no_mangle)]
pub fn collect_plain_chain(a: Vec<(u64, Plain)>, b: Vec<(u64, Plain)>) -> BTreeMap<u64, Plain> { a.into_iter().chain(b).collect() }
#[unsafe(no_mangle)]
pub fn collect_niche_chain(a: Vec<(u64, Niche)>, b: Vec<(u64, Niche)>) -> BTreeMap<u64, Niche> { a.into_iter().chain(b).collect() }
#[unsafe(no_mangle)]
pub fn collect_owned_chain(a: Vec<(u64, Owned)>, b: Vec<(u64, Owned)>) -> BTreeMap<u64, Owned> { a.into_iter().chain(b).collect() }
#[repr(u64)]
pub enum Flag { A, B }
#[repr(C)]
pub struct WordNiche { pub flag: Flag, pub words: [u64; 15] }
const _: () = assert!(size_of::<WordNiche>() == 128);
#[unsafe(no_mangle)]
pub fn collect_word_niche(v: Vec<(u64, WordNiche)>) -> BTreeMap<u64, WordNiche> { v.into_iter().collect() }
#[unsafe(no_mangle)]
pub fn collect_word_niche_chain(a: Vec<(u64, WordNiche)>, b: Vec<(u64, WordNiche)>) -> BTreeMap<u64, WordNiche> { a.into_iter().chain(b).collect() }
