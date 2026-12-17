// Independently authored from documented #115 machine contracts. MIT.
use std::io::{self, BufRead};
const D: u128 = 100_000_000_000_000;
const CAP: u64 = 10_000_000_000_000_000;
fn convert(q:u64, lane:usize, x:&[u64], events:&mut Vec<String>) -> Result<u64, ()> {
    let index=x[4];
    if index==0 {return Ok(q/100)}
    let rate=x[8+lane*3];
    events.push(format!("r:{index}"));
    if rate==0 {return Ok(0)}
    events.push(format!("s:{q}:{index}:{rate}:0"));
    let v=if x[9+lane*3]&1!=0 {x[10+lane*3]} else {0};
    if index==1 {return Ok(v)}
    if index>=x[5] {return Err(())}
    Ok(if x[6]==4 && x[7]==0x45505948 {v} else {v.min(CAP)})
}
fn evaluate(x:&[u64])->String {
    let mut events=Vec::new();
    let p=(x[0] as u128)*(x[1] as u128);
    let q=p/D+u128::from(p%D!=0);
    let a=if q>u64::MAX as u128 {"1:3".to_owned()} else {
        match convert(q as u64,0,x,&mut events) {Ok(v)=>format!("0:{v}"),Err(())=>return format!("panic|{}",events.join(","))}
    };
    let p=(x[2] as u128)*(x[3] as u128);
    let q=p/D;
    let b=if q>u64::MAX as u128 {"1:3".to_owned()} else {
        match convert(q as u64,1,x,&mut events) {Ok(v)=>format!("0:{v}"),Err(())=>return format!("panic|{}",events.join(","))}
    };
    format!("{a} {b}|{}",events.join(","))
}
fn main(){for l in io::stdin().lock().lines(){let l=l.unwrap();let x:Vec<u64>=l.split_whitespace().map(|s|s.parse().unwrap()).collect();assert_eq!(x.len(),14);println!("{}",evaluate(&x));}}
