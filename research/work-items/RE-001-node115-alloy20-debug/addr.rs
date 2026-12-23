use alloy_primitives::{Address, FixedBytes};
use std::fmt::{Debug, Formatter, LowerHex, Result};
type F<T> = fn(&T, &mut Formatter<'_>) -> Result;
type B = FixedBytes<20>;
fn main() {
    std::hint::black_box((
        <Address as Debug>::fmt as F<Address>,
        <&Address as Debug>::fmt as F<&Address>,
        <B as Debug>::fmt as F<B>,
        <&B as Debug>::fmt as F<&B>,
        <B as LowerHex>::fmt as F<B>,
    ));
}
