// SPDX-License-Identifier: MIT
use std::io::{self, BufRead};
#[derive(Clone, Copy)]
struct Registry { base: u64, len: u64, singleton_key: u64, present: bool, replies: [(u64,u64);2] }
#[derive(Debug, PartialEq)]
enum Reply { Found(u64,u64,u64), Absent, Error(u16,Option<u64>), Bounds(u64,u64) }
// Registry names and Reply variants are inferred, not recovered identifiers.
#[inline(never)]
#[no_mangle]
fn convert(key:u64, limit:u64, primary:Registry, secondary:Registry)->(Reply,u64) {
    let first = match primary.len { 0=>false, 1=>primary.singleton_key==key, _=>primary.replies[0].0==1 };
    if first {
        let index = if primary.len==1 {0} else {
            let (tag,index)=primary.replies[1];
            if tag&1==0 {return (Reply::Error(253,None),0)}
            if index>=primary.len {return (Reply::Bounds(index,primary.len),0)}
            if !primary.present {return (Reply::Error(253,None),0)}
            index
        };
        return (Reply::Found(0,key,primary.base.wrapping_add(index.wrapping_mul(120))),0)
    }
    if key>=limit {return (Reply::Error(253,Some(key)),1)}
    let repeated = match primary.len {0=>false,1=>primary.singleton_key==key,_=>primary.replies[1].0==1};
    if repeated {return (Reply::Error(255,Some(key)),1)}
    let index = match secondary.len {
        0=>return (Reply::Absent,2),
        1=>{if secondary.singleton_key!=key {return (Reply::Absent,2)} 0},
        _=>{
            let (tag,index)=secondary.replies[0];
            if tag&1==0 {return (Reply::Absent,2)}
            if index>=secondary.len {return (Reply::Bounds(index,secondary.len),2)}
            if !secondary.present {return (Reply::Absent,2)}
            index
        }
    };
    (Reply::Found(1,key,secondary.base.wrapping_add(index.wrapping_mul(96))),2)
}
fn pack(r:Reply,drops:u64)->String {
    if let Reply::Bounds(index,len)=r {return format!("bounds:{index}:{len}|{drops}")}
    let mut b=[0xa5u8;112];
    fn word(b:&mut [u8],o:usize,v:u64){b[o..o+8].copy_from_slice(&v.to_le_bytes())}
    match r {
        Reply::Found(tag,key,ptr)=>{b[..2].copy_from_slice(&418u16.to_le_bytes());word(&mut b,8,tag);word(&mut b,16,key);word(&mut b,24,ptr)},
        Reply::Absent=>{b[..2].copy_from_slice(&418u16.to_le_bytes());word(&mut b,8,2)},
        Reply::Error(tag,key)=>{b[..2].copy_from_slice(&tag.to_le_bytes());if let Some(k)=key {word(&mut b,8,k)}},
        Reply::Bounds(..)=>unreachable!()
    }
    format!("{}|{drops}",b.iter().map(|v|format!("{v:02x}")).collect::<String>())
}
fn main(){
    for line in io::stdin().lock().lines(){
        let v:Vec<u64>=line.unwrap().split_whitespace().map(|v|v.parse().unwrap()).collect();
        assert_eq!(v.len(),14);
        let primary=Registry{base:0x4000,len:v[2],singleton_key:v[3],present:v[4]!=0,replies:[(v[8],v[9]),(v[10],v[11])]};
        let secondary=Registry{base:0x5000,len:v[5],singleton_key:v[6],present:v[7]!=0,replies:[(v[12],v[13]),(0,0)]};
        let (r,d)=convert(v[0],v[1],primary,secondary);println!("{}",pack(r,d));
    }
}
#[cfg(test)] mod tests {
 use super::*;
 fn empty()->Registry{Registry{base:0x4000,len:0,singleton_key:0,present:true,replies:[(0,0);2]}}
 #[test] fn lifetime_is_borrowed_index_only(){let p=Registry{len:1,singleton_key:9,..empty()};assert_eq!(convert(9,0,p,empty()),(Reply::Found(0,9,0x4000),0));}
 #[test] fn range_is_unsigned(){assert_eq!(convert(u64::MAX,u64::MAX,empty(),empty()),(Reply::Error(253,Some(u64::MAX)),1));}
 #[test] fn absent_preserves_payload(){let s=pack(Reply::Absent,2);assert_eq!(&s[32..224],"a5".repeat(96));}
}
