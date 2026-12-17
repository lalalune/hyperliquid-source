// MIT. Execute only reconstructed Rust; fallback is an explicit ABI hook.
#[path="candidate.rs"] mod candidate;
use candidate::{Meta,Prices,price_lookup};
use std::collections::{BTreeMap,VecDeque};
use std::io::{self,BufRead};
fn main() {
    assert_eq!(std::mem::offset_of!(Meta, prices),0x288);
    for line in io::stdin().lock().lines() {
        let v:Vec<u64>=line.unwrap().split_whitespace().map(|s|s.parse().unwrap()).collect();
        let (kind,head,key,n)=(v[0],v[1] as usize,v[2] as usize,v[3] as usize);
        let rows:Vec<_>=(0..n).map(|i|(v[4+i*2] as usize,v[5+i*2])).collect();
        let prices=if kind==0 {
            let mut q=VecDeque::with_capacity(n.max(1));
            let cap=q.capacity();
            for _ in 0..cap {q.push_back((0,0));}
            for _ in 0..head%cap {let z=q.pop_front().unwrap();q.push_back(z);}
            for (i,row) in rows.iter().enumerate() {q[i]=*row;}
            q.truncate(n);
            Prices::Ring(q)
        } else {Prices::Tree(rows.iter().copied().collect::<BTreeMap<_,_>>())};
        let meta=Meta {opaque:[0;0x288],prices};
        println!("{}",price_lookup(&meta,key));
    }
}
