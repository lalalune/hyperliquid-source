// SPDX-License-Identifier: MIT
//! Node #115 Debug vtables of OrderBuilderInfo / SubBuilder (fees, issue 3913).
//! One-crate control: Addr is defined here, so User::fmt takes its Display fn with lea, not a GOT load.
#![forbid(unsafe_code)]
#![allow(dead_code)]
use std::fmt;
use std::hint::black_box;

#[derive(Clone, Copy)]
pub struct Addr([u8; 20]);
impl fmt::Display for Addr {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("addr")
    }
}

pub struct User(pub Addr);
impl fmt::Debug for User {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let a = self.0;
        write!(f, "User({a})")
    }
}

#[derive(Debug)]
pub struct Decibps(u64);

#[derive(Debug)]
pub struct SubBuilder {
    pub builder: User,
    pub share: Decibps,
}

#[derive(Debug)]
pub struct OrderBuilderInfo {
    pub builder: User,
    pub fee_rate: Decibps,
    pub sub_builders: Vec<SubBuilder>,
}

fn main() {
    let s = SubBuilder { builder: User(Addr([black_box(1); 20])), share: Decibps(black_box(5)) };
    let o = OrderBuilderInfo { builder: User(Addr([black_box(2); 20])), fee_rate: Decibps(black_box(7)), sub_builders: vec![s] };
    let r = black_box(&o);
    println!("{:?}", r);
    println!("{:?}", black_box(&r.fee_rate));
    println!("{:?}", black_box(&r.sub_builders[0]));
}
