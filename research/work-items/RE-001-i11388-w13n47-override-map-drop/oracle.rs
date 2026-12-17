// SPDX-License-Identifier: MIT
// Independent ownership model: keys own buffers; nodes own children.
use std::io::{self, Read};
fn visit(it: &mut impl Iterator<Item=u64>, events: &mut Vec<(u64,u64)>, expected_height: Option<u64>) {
    let addr=it.next().unwrap(); let height=it.next().unwrap(); let n=it.next().unwrap();
    assert!(n<=11); if let Some(h)=expected_height { assert_eq!(height,h); }
    for _ in 0..n { let cap=it.next().unwrap(); let ptr=it.next().unwrap(); if cap!=0 { events.push((ptr,cap)); } }
    if height>0 { for _ in 0..=n { visit(it,events,Some(height-1)); } }
    events.push((addr,if height==0 {632} else {728}));
}
fn main() {
    let mut text=String::new(); io::stdin().read_to_string(&mut text).unwrap();
    let mut it=text.split_whitespace().map(|s|s.parse::<u64>().unwrap());
    let mut events=Vec::new(); if it.next().unwrap()!=0 { visit(&mut it,&mut events,None); }
    assert!(it.next().is_none()); events.sort_unstable();
    for (p,n) in events { println!("{p} {n} 0"); }
}
