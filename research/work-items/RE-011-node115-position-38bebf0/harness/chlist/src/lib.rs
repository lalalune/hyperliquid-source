//! Stand-in for the crate that owns the clearinghouse list lookup (drop glue copy 0x44e0810).
use up::{Ch, E};
pub fn get_ch(chs: &[Ch], dex: usize) -> Result<&Ch, E> { chs.get(dex).ok_or(E::MissingIndex) }

/// Second owner of this crate drop glue copy, so the copy stays a shared out-of-line function.
#[inline(never)]
pub fn discard(e: up::E) { drop(e) }

pub fn ch(chs: &[Ch], n: u64) -> &Ch { get_ch(chs, (n / 10000) as usize).unwrap() }
