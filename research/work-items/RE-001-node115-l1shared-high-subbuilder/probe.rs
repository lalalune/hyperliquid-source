#![allow(dead_code)]
use std::fmt::{self, Debug};
struct User([u8; 20]);
impl Debug for User {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "User({})", address::Address(address::Bytes(self.0)))
    }
}
#[derive(Debug)]
struct Decibps(u64);
#[derive(Debug)]
struct SubBuilder {
    builder: User,
    share: Decibps,
}
#[derive(Debug)]
struct OrderBuilderInfo {
    builder: User,
    fee_rate: Decibps,
    sub_builders: Vec<SubBuilder>,
}
fn main() {
    std::hint::black_box(<&OrderBuilderInfo as Debug>::fmt as fn(_, _) -> _);
    std::hint::black_box(<&SubBuilder as Debug>::fmt as fn(_, _) -> _);
}
