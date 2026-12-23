//! Probe: fmt trait-object vtables of the l1-shared types Round, Decibps and ConsensusTxHash (issue 3914).
use core::fmt::Debug;

#[derive(Debug)]
pub struct Round(pub u64);

#[inline(never)]
pub fn dyn_round(x: &Round) -> &dyn Debug { x }

#[inline(never)]
pub fn dyn_ref_round<'a>(x: &'a &'a Round) -> &'a dyn Debug { x }

#[derive(Debug)]
pub struct Decibps(pub u64);

#[inline(never)]
pub fn dyn_decibps(x: &Decibps) -> &dyn Debug { x }

#[inline(never)]
pub fn dyn_ref_decibps<'a>(x: &'a &'a Decibps) -> &'a dyn Debug { x }

#[derive(Debug)]
pub struct ConsensusTxHash(pub [u8; 32]);

#[inline(never)]
pub fn dyn_consensustxhash(x: &ConsensusTxHash) -> &dyn Debug { x }

#[inline(never)]
pub fn dyn_ref_consensustxhash<'a>(x: &'a &'a ConsensusTxHash) -> &'a dyn Debug { x }
