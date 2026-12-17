// MIT. Independently authored decision model, not a complete jemalloc callback.
use std::io::{self, BufRead};
fn arena(index: u64, count: u32) -> bool {
    index == 4096 || index == 4097 || index <= u64::from(count)
}
fn slot(index: u64, count: u32) -> Option<u32> {
    if index == 4096 { return Some(0); }
    if index == 4097 { return Some(1); }
    if index == u64::from(count) { return Some(0); }
    if index > u64::from(count) { return None; }
    let s = (index as u32).wrapping_add(2);
    if s == u32::MAX { None } else { Some(s) }
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let a: Vec<u64> = line.split_whitespace().map(|x| x.parse().unwrap()).collect();
        let s = slot(a[0], a[1] as u32);
        println!("{} {} {}", u8::from(arena(a[0], a[1] as u32)),
                 s.map(|v| i64::from(v)).unwrap_or(-1), u8::from(s.is_some() && a[2] != 0));
    }
}
