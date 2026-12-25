//! 0x23fea20: drops expired entries. MIT.
#![allow(dead_code)]
mod l1_map; mod time; mod age; mod recent; mod other;
#[inline(never)] pub fn keep() -> usize { recent::Recent::prune as usize ^ other::other as usize ^ other::two as usize }
