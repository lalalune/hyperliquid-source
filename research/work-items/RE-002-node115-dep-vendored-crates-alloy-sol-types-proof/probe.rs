use alloy_sol_types::abi::token::{DynSeqToken, PackedSeqToken, Token, WordToken as W};

type Input<'a> = (PackedSeqToken<'a>, DynSeqToken<W>, W, W, W, W, W, W);

#[inline(never)]
fn count(input: &Input<'_>) -> usize {
    input.tail_words()
}

pub fn probe(input: &Input<'_>) -> usize {
    count(input)
}
