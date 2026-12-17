// SPDX-License-Identifier: MIT
// Independent semantic reconstruction of #115 VA 0x2f19330.
use std::io::{self, BufRead};
const NICHE: u64 = 1 << 63;
#[derive(Debug, PartialEq)]
pub struct Row { pub name: Vec<u8>, pub value: Option<[u8; 2]> }
pub enum Lookup<'a> {
    Absent,
    Tree { nonempty: bool, resolved: Option<&'a [u8; 2]> },
    Ring { capacity: u64, head: u64, len: u64, rank: Option<u64>, storage: &'a [[u8; 2]] },
}
/// The two lookup helpers are inputs, not reconstructed map searches.
/// Ring invariants and an initialized native string are caller preconditions.
#[inline(never)]
pub fn convert_row(marker: u64, name: &[u8], lookup: Lookup<'_>) -> Option<Row> {
    if marker == NICHE { return None; }
    let name = name.to_vec();
    let cell = match lookup {
        Lookup::Absent => return None,
        Lookup::Tree { nonempty, resolved } => {
            if !nonempty { return None; }
            resolved?
        }
        Lookup::Ring { capacity, head, len, rank, storage } => {
            let rank = rank?;
            if rank >= len { return None; }
            let mut index = rank.wrapping_add(head);
            if index >= capacity { index = index.wrapping_sub(capacity); }
            &storage[index as usize]
        }
    };
    let value = if cell[0] == 2 { None } else { Some(*cell) };
    Some(Row { name, value })
}
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap(); let f: Vec<_> = line.split_whitespace().collect();
        let n: Vec<u64> = f[..9].iter().map(|s|s.parse().unwrap()).collect();
        let name = if f[9] == "-" { vec![] } else { (0..f[9].len()).step_by(2).map(|i|u8::from_str_radix(&f[9][i..i+2],16).unwrap()).collect() };
        let cell = [n[7] as u8,n[8] as u8];
        let mut storage = vec![[9,99]; n[3] as usize];
        if n[3] != 0 && n[6] < n[5] { let i=(n[4]+n[6])%n[3]; storage[i as usize]=cell; }
        let lookup = match n[1] {
            0=>Lookup::Absent,
            1=>Lookup::Tree { nonempty:n[2]!=0, resolved:if n[6]==u64::MAX {None}else{Some(&cell)} },
            _=>Lookup::Ring { capacity:n[3],head:n[4],len:n[5],rank:if n[6]==u64::MAX {None}else{Some(n[6])},storage:&storage },
        };
        match convert_row(n[0],&name,lookup) {
            None=>println!("absent"),
            Some(r)=>{let s:String=r.name.iter().map(|b|format!("{b:02x}")).collect(); let s=if s.is_empty(){"-"}else{&s}; match r.value {None=>println!("{s} null"),Some(v)=>println!("{s} {} {}",v[0],v[1])}}
        }
    }
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn niche_is_exact() { for m in [0,NICHE-1,NICHE+1,u64::MAX] { assert!(convert_row(m,b"",Lookup::Tree{nonempty:true,resolved:Some(&[0,1])}).is_some()); } assert!(convert_row(NICHE,b"",Lookup::Absent).is_none()); }
    #[test] fn copy_and_nullable_value() { let mut name=b"abc".to_vec(); let r=convert_row(0,&name,Lookup::Tree{nonempty:true,resolved:Some(&[2,255])}).unwrap(); name[0]=0; assert_eq!(r.name,b"abc"); assert_eq!(r.value,None); }
    #[test] fn rank_boundary_and_wrap() { let s=[[1,17],[0,23],[1,99]]; assert_eq!(convert_row(0,b"x",Lookup::Ring{capacity:3,head:2,len:2,rank:Some(1),storage:&s}).unwrap().value,Some([1,17])); assert!(convert_row(0,b"x",Lookup::Ring{capacity:3,head:2,len:2,rank:Some(2),storage:&s}).is_none()); }
}
