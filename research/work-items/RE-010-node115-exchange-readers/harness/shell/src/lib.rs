//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
//! A library crate, because rustc exports its never-inlined generic functions (`rmp_serde::decode::any_num`) and calls them through a slot.
#![allow(dead_code)]
#[allow(non_snake_case)]
mod exchange;
#[allow(non_snake_case)]
mod locus;

pub fn run(b: &[u8]) { exchange::run(b); locus::run(b); }
