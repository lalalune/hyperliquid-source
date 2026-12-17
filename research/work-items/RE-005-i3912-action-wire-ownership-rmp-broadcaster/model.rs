// MIT. Independent semantic models; no target machine code or inferred source.
use std::io::{self, BufRead};
fn name(bytes: &[u8]) -> Option<u8> {
    match bytes { b"Evm" => Some(0), b"Broadcaster" => Some(1), _ => None }
}
// This models only header routing, not the delegated fallback decoder.
fn header(bytes: &[u8]) -> String {
    let Some(&b) = bytes.first() else { return "eof:0".into() };
    let (n, used) = match b {
        0x80..=0x8f => ((b & 15) as u32, 1),
        0xde | 0xdf => {
            let width = if b == 0xde {2} else {4};
            if bytes.len() < width + 1 {return format!("fallback-truncated:{}", bytes.len())}
            let n = bytes[1..=width].iter().fold(0u32, |n, b| (n << 8) | *b as u32);
            (n, width + 1)
        }
        _ => return "fallback:1".into(),
    };
    if n == 1 {format!("map:{used}")} else {format!("count:{n}:{used}")}
}
// Full normal-return map adapter, conditional on opaque child outcomes.
// Initial fill represents unspecified bytes, not target padding guarantees.
fn adapter(key: &[u8;32], child: &[u8;40]) -> (&'static str, [u8;40]) {
    let mut out=[0xa5;40];
    if key[0] != 9 {
        out[0]=1; out[8..40].copy_from_slice(key); return ("key-error",out)
    }
    let broad=key[1]==1;
    let ok=if broad {child[0]==9} else {child[0]!=1};
    if ok {
        out[0]=0;out[1]=if broad {1} else {0};
        let n=if broad {20} else {32};out[2..2+n].copy_from_slice(&child[1..1+n]);
    } else {
        out[0]=1;
        let start=if broad {0} else {8};out[8..40].copy_from_slice(&child[start..start+32]);
    }
    (if broad {"broadcaster"} else {"evm"},out)
}
fn bytes(s:&str)->Vec<u8>{if s=="-" {vec![]} else {(0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).unwrap()).collect()}}
fn main(){
 for line in io::stdin().lock().lines(){
  let line=line.unwrap();let a:Vec<_>=line.split_whitespace().collect();
  match a[0]{
   "k"=>println!("{}",name(&bytes(a[1])).map(|v|v.to_string()).unwrap_or("unknown".into())),
   "h"=>println!("{}",header(&bytes(a[1]))),
   "p"=>{let k: [u8;32]=bytes(a[1]).try_into().unwrap();let c:[u8;40]=bytes(a[2]).try_into().unwrap();let (route,out)=adapter(&k,&c);println!("{}:{}",route,out.iter().map(|b|format!("{b:02x}")).collect::<String>())},
   _=>panic!("bad test command")
  }
 }
}
