#![forbid(unsafe_code)]
//! Independently authored: serde-derived newtype deserializers of the risk question book ids.
use serde::Deserialize;
use std::hint::black_box;

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome(pub u64);

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettledOutcome(pub u64);

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Question(pub u64);

type De<'a> = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'a, [u8]>>;
type R<T> = Result<T, rmp_serde::decode::Error>;

fn main() {
    black_box(<Outcome as Deserialize<'static>>::deserialize as fn(&'static mut De<'static>) -> R<Outcome>);
    black_box(<SettledOutcome as Deserialize<'static>>::deserialize as fn(&'static mut De<'static>) -> R<SettledOutcome>);
    black_box(<Question as Deserialize<'static>>::deserialize as fn(&'static mut De<'static>) -> R<Question>);
}
