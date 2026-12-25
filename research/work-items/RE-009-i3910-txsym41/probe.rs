#![forbid(unsafe_code)]
// Retain the five concrete upstream constructors without calling any of them.
use alloy_consensus::{Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy};
use alloy_primitives::{B256, Signature};
use std::hint::black_box;

type Constructor<T> = fn(T, Signature, B256) -> Signed<T>;

fn main() {
    black_box(Signed::new_unchecked as Constructor<TxLegacy>);
    black_box(Signed::new_unchecked as Constructor<TxEip2930>);
    black_box(Signed::new_unchecked as Constructor<TxEip1559>);
    black_box(Signed::new_unchecked as Constructor<TxEip4844>);
    black_box(Signed::new_unchecked as Constructor<TxEip7702>);
}
