//! Outcome questions of the spot state: plans of the user actions that merge a question or negate an outcome.
use crate::qtys::Wei;
use indexmap::IndexMap;
use std::collections::BTreeSet;

pub type Token = u64;
#[repr(C)]
pub struct Outcome { name0: String, pub token0: Token, name1: String, pub token1: Token, c: [u64; 10] }
#[repr(C)]
pub struct Question { name: String, text: String, pub fallback: u64, pub named: BTreeSet<u64>, b: [u64; 3] }
impl Question {
    pub fn outcomes(&self) -> impl Iterator<Item = u64> + '_ { std::iter::once(self.fallback).chain(self.named.iter().copied()) }
}
#[repr(C)]
pub struct Registry { pub a: [u64; 18], pub outcomes: IndexMap<u64, Outcome>, pub questions: IndexMap<u64, Question> }
const _: () = assert!(std::mem::offset_of!(Registry, questions) == 0xd8 && size_of::<Outcome>() == 0x90 && size_of::<Question>() == 0x68);

pub struct Negate { pub legs: Vec<(u64, Token)>, pub outcome: u64, pub amount: Wei, pub token: Token }

