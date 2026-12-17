#![allow(dead_code)]
use std::fmt::Debug;
#[derive(Debug)]
struct PriorityRate(u32);
#[derive(Debug)]
struct Decibps(u64);

fn main() {
    std::hint::black_box(<&PriorityRate as Debug>::fmt as fn(_, _) -> _);
    std::hint::black_box(<PriorityRate as Debug>::fmt as fn(_, _) -> _);
    std::hint::black_box(<&Decibps as Debug>::fmt as fn(_, _) -> _);
    std::hint::black_box(<Decibps as Debug>::fmt as fn(_, _) -> _);
}
