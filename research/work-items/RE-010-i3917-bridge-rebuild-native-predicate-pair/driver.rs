// MIT. Runs only independently authored reconstruction code.
include!("predicate.rs");
use std::io::{self, Read};
fn parse(it: &mut std::str::SplitWhitespace<'_>, arena: &mut Vec<Box<[Token]>>) -> Token {
    let tag: u8 = it.next().unwrap().parse().unwrap();
    let mut children = Vec::new();
    if tag >= 7 && tag <= 9 {
        let n: usize = it.next().unwrap().parse().unwrap();
        for _ in 0..n { children.push(parse(it, arena)); }
    }
    let children = children.into_boxed_slice();
    let out = Token { tag, pad: [0x5a;7], capacity: usize::MAX,
        children: children.as_ptr(), len: children.len(), last: 0xdeadbeef };
    arena.push(children); out
}
fn main() {
    assert_eq!(std::mem::size_of::<Token>(),40);
    assert_eq!(std::mem::align_of::<Token>(),8);
    assert_eq!(std::mem::offset_of!(Token, children),16);
    assert_eq!(std::mem::offset_of!(Token, len),24);
    let mut input=String::new(); io::stdin().read_to_string(&mut input).unwrap();
    for line in input.lines() {
        let mut arena=Vec::new(); let mut it=line.split_whitespace();
        let t=parse(&mut it,&mut arena); assert!(it.next().is_none());
        // All backing allocations stay live, independent of arena Vec moves.
        let snapshot:Vec<_>=arena.iter().flat_map(|a|a.iter()).map(|x|
            (x.tag,x.pad,x.capacity,x.children,x.len,x.last)).collect();
        let (x,y)=unsafe{(a(&t),b(&t))};
        assert_eq!(snapshot,arena.iter().flat_map(|a|a.iter()).map(|x|
            (x.tag,x.pad,x.capacity,x.children,x.len,x.last)).collect::<Vec<_>>());
        println!("{} {}",u8::from(x),u8::from(y));
    }
}
