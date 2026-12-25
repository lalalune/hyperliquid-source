//! One step of the vote trackers of node #115 (0x54cae80).
mod error;
mod map;
mod outside;
mod vote;

use error::Error;
use map::Map;
use outside::*;
use std::collections::BTreeSet;
use vote::{Address, ValidatorL1VoteAction};

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    days: i32,
    secs: u32,
    frac: u32,
}

#[derive(Clone, Copy)]
pub enum Kind { A, B, C, D, E, F }
pub struct Round { words: [u64; 7], kind: Kind }
pub struct Digest([u64; 4]);
pub struct Voters(Map<Digest, ()>);
pub type Ready = (Round, (Voters, Voters, Digest));

pub struct Bridge([u64; 64]);
pub struct Stakes([u64; 42]);
pub struct TrackerA([u64; 23]);
pub struct TrackerB([u64; 23]);

#[repr(C)]
pub struct Votes { state: [u64; 14], expiry: Time, done: bool }

#[repr(C)]
pub struct L1Votes { map: Map<ValidatorL1VoteAction, Votes>, unread: [u64; 4], enabled: bool }

/// The recording copy of the state holds 0xb70 more bytes before the bridge.
const GAP: usize = if cfg!(feature = "recording") { 0xb70 } else { 0 };

/// The fields this function reads, at the offsets of the timed copy.
#[repr(C)]
pub struct State {
    unread0: [u64; 12],
    time: Time,                    // 0x60
    unread1: [u8; 0xbb8 - 0x6c + GAP],
    bridge: Bridge,                // 0xbb8
    validators: BTreeSet<Address>, // 0xdb8
    unread2: [u8; 0x3d98 - 0xdd0],
    a: TrackerA,                   // 0x3d98
    b: TrackerB,                   // 0x3e50
    stakes: Stakes,                // 0x3f08
    l1: L1Votes,                   // 0x4058
}

#[repr(u8)]
pub enum Step { Bridge, L1Votes, A, B }

impl State {
    fn ready_rounds(&mut self, validators: &&BTreeSet<Address>) -> Vec<(Round, Digest)> {
        let stakes = &self.stakes;
        bridge_ready(&mut self.bridge, stakes, validators).into_iter().map(|(round, (_, _, digest))| (round, digest)).collect()
    }
    fn credit_round(&mut self, round: Round, digest: Digest, time: &Time) {
        credit(self, &round, &digest, time);
    }
}

#[no_mangle]
pub fn vote_step(s: &mut State, step: Step) {
    let time = s.time;
    let p: *mut State = s;
    // SAFETY: never run. The node passes the set and a tracker of the state next to the state itself.
    let (validators, a, b) = unsafe { (&(*p).validators, &mut (*p).a, &mut (*p).b) };
    match step {
        Step::Bridge => {
            for (round, digest) in s.ready_rounds(&validators) {
                s.credit_round(round, digest, &time);
            }
        }
        Step::A => prune_a(a, s, &s.stakes, &validators),
        Step::B => prune_b(b, s, &s.stakes, &validators),
        Step::L1Votes => {
            if !s.l1.enabled {
                return;
            }
            let ready: Vec<ValidatorL1VoteAction> = s.l1.map.iter_mut().filter_map(|(vote, votes)| {
                if votes.done || time > votes.expiry || votes_ready(votes, &validators).is_empty() {
                    return None;
                }
                votes.done = true;
                Some(vote.clone())
            }).collect();
            for vote in ready {
                if let Err(e) = apply(vote.clone(), s) {
                    drop(e);
                }
            }
        }
    }
}

/// Further users of the drop glue, so that it stays a function.
#[no_mangle]
pub fn drops(a: Vec<ValidatorL1VoteAction>, b: Vec<Error>, c: Box<ValidatorL1VoteAction>, d: Box<Error>) {
    drop((a, b, c, d));
}

unsafe extern "Rust" {
    safe fn far_credit(s: &mut State, words: [u64; 7], kind: u8, digest: [u64; 4], time: Time);
}
/// Reads its arguments and keeps no reference to them, which the caller's compiler can see.
#[inline(never)]
pub fn credit(s: &mut State, round: &Round, digest: &Digest, time: &Time) {
    far_credit(s, std::hint::black_box(round.words), round.kind as u8, digest.0, *time);
}
