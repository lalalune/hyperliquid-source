//! Ring clone of margin tier rows. Field names are descriptive. Compiled, never run.
#![allow(dead_code)]
use std::{collections::VecDeque, hint::black_box, num::NonZeroU8};
/// Leverage, maintenance deduction, optional upper bound: this declaration order is what the node's loads need.
#[derive(Clone)] pub struct Tier<X> { max_leverage: NonZeroU8, deduction: X, upper_bound: Option<X> }
type Row = (u64, Tier<u64>);
fn main() { black_box(<VecDeque<Row> as Clone>::clone as fn(&VecDeque<Row>) -> VecDeque<Row>); }
