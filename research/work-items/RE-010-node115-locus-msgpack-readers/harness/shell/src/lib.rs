//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
//! A library crate, because rustc exports its never-inlined generic functions (`rmp_serde::decode::any_num`) and calls them through a slot.
#![allow(dead_code)]
mod base;
#[allow(non_snake_case)]
mod locus;

pub fn run(b: &[u8]) { locus::run(b); }
