use node115_bridge_word_flatten::token_shape::{TokenShape as T, NormalizedShape as N};
use std::io::{self, BufRead};
fn parse(it: &mut std::str::SplitWhitespace<'_>) -> T {
    let tag: u8 = it.next().unwrap().parse().unwrap();
    match tag {
        0 => T::Address, 3 => T::Int, 4 => T::Uint, 5 => T::Bool,
        1 | 2 | 6 => {
            let n = it.next().unwrap().parse().unwrap();
            match tag { 1 => T::FixedBytes(n), 2 => T::Bytes(n), _ => T::String(n) }
        }
        7..=9 => {
            let n: usize = it.next().unwrap().parse().unwrap();
            let v = (0..n).map(|_| parse(it)).collect();
            match tag { 7 => T::FixedArray(v), 8 => T::Array(v), _ => T::Tuple(v) }
        }
        _ => panic!("invalid fixture tag"),
    }
}
fn show(n: &N) -> String {
    match n {
        N::Static(w) => format!("0:{w}"), N::Dynamic(w) => format!("2:{w}"),
        N::StaticGroup(v) | N::DynamicGroup(v) | N::Array(v) => {
            let c = match n { N::StaticGroup(_) => 1, N::DynamicGroup(_) => 3, _ => 4 };
            format!("{c}[{}]", v.iter().map(show).collect::<Vec<_>>().join(","))
        }
    }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap(); let mut it = line.split_whitespace();
        let t = parse(&mut it); assert!(it.next().is_none());
        let output = match t.normalize() { Ok(n) => show(&n), Err(e) => format!("{e:?}") };
        println!("{} {output}", u8::from(t.is_dynamic()));
    }
}
