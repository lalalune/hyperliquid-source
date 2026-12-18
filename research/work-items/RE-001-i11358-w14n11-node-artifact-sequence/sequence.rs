// SPDX-License-Identifier: MIT
// Independent reconstruction of the complete 0x4e249e0 control contract.
// Helper results are opaque. This safe boundary is not the native Vec ABI.
use std::cell::RefCell;
use std::io::{self, BufRead};
pub type Value = [u64; 9];
pub type Map = [u64; 4];
pub trait Helpers {
    fn map(&self, value: Value) -> Map;
    fn optional(&self, value: Value) -> [u64; 2];
    fn length(&self, actual: usize, excess: bool) -> u64;
    fn invalid(&self, value: Value) -> u64;
    fn drop_value(&self, value: Value);
    fn drop_map(&self, value: Map);
    fn drop_complete(&self, value: [u64; 7]);
    fn rest(&self, consumed: usize, total: usize);
}
struct Rest<'a, H: Helpers> { h: &'a H, used: usize, total: usize }
impl<H: Helpers> Drop for Rest<'_, H> {
    fn drop(&mut self) { self.h.rest(self.used, self.total); }
}
struct MapGuard<'a, H: Helpers> { h: &'a H, value: Option<Map> }
impl<H: Helpers> Drop for MapGuard<'_, H> {
    fn drop(&mut self) { if let Some(v)=self.value.take() { self.h.drop_map(v); } }
}
struct ValueGuard<'a, H: Helpers> { h: &'a H, value: Value }
impl<H: Helpers> Drop for ValueGuard<'_, H> {
    fn drop(&mut self) { self.h.drop_value(self.value); }
}
struct Complete<'a, H: Helpers> { h: &'a H, value: Option<[u64; 7]> }
impl<H: Helpers> Drop for Complete<'_, H> {
    fn drop(&mut self) { if let Some(v)=self.value.take() { self.h.drop_complete(v); } }
}
fn take(input: &[Value], rest: &mut Rest<'_, impl Helpers>) -> Option<Value> {
    let v=*input.get(rest.used)?;
    rest.used+=1;
    if v[0]==0x8000_0000_0000_0005 { None } else { Some(v) }
}
fn error(out: &mut [u64;7], e:u64) { out[0]=2; out[1]=e; }
#[inline(never)]
pub fn decode<H: Helpers>(input: &[Value], out: &mut [u64;7], h:&H) {
    let mut rest=Rest { h, used:0, total:input.len() };
    let Some(first)=take(input,&mut rest) else { error(out,h.length(0,false)); return; };
    let map=h.map(first);
    if map[0]==0x8000_0000_0000_0001 { error(out,map[1]); return; }
    let mut map_guard=MapGuard { h,value:Some(map) };
    let Some(second)=take(input,&mut rest) else { error(out,h.length(1,false)); return; };
    if second[0]!=0x8000_0000_0000_0002 {
        let value=ValueGuard { h,value:second };
        error(out,h.invalid(value.value));
        drop(value);
        return;
    }
    let hf=match second[1] {
        0 => (second[2] as f64).to_bits(),
        1 => ((second[2] as i64) as f64).to_bits(),
        _ => second[2],
    };
    let Some(third)=take(input,&mut rest) else { error(out,h.length(2,false)); return; };
    let oqf=h.optional(third);
    if oqf[0]==2 { error(out,oqf[1]); return; }
    *out=[oqf[0],oqf[1],map[0],map[1],map[2],map[3],hf];
    map_guard.value=None;
    let mut completed=Complete { h,value:Some(*out) };
    if input.len()!=3 { error(out,h.length(input.len(),true)); return; }
    completed.value=None;
}
#[derive(Default)]
struct Probe { log:RefCell<Vec<String>>, cap:u64, optional_tag:u64, panic_at:Option<&'static str> }
impl Probe {
    fn event(&self,s:String) {
        self.log.borrow_mut().push(s.clone());
        if self.panic_at==Some(s.as_str()) { panic!("injected helper unwind"); }
    }
}
impl Helpers for Probe {
    fn map(&self,_:Value)->Map { self.event("map".into()); [self.cap,111,222,333] }
    fn optional(&self,_:Value)->[u64;2] { self.event("optional".into()); [self.optional_tag,444] }
    fn length(&self,n:usize,excess:bool)->u64 { self.event(format!("length:{n}:{excess}")); 1000+n as u64 }
    fn invalid(&self,_:Value)->u64 { self.event("invalid".into()); 555 }
    fn drop_value(&self,_:Value) { self.event("drop-value".into()); }
    fn drop_map(&self,v:Map) {
        if v[0]==0x8000_0000_0000_0000 { self.event(format!("drop-special:{}",v[1])); }
        else if v[0]!=0 { self.event(format!("free:{}:{}:0",v[1],v[0].wrapping_mul(40))); }
    }
    fn drop_complete(&self,v:[u64;7]) { self.event("drop-complete".into()); self.drop_map([v[2],v[3],v[4],v[5]]); }
    fn rest(&self,used:usize,total:usize) { self.event(format!("rest:{used}:{total}")); }
}
fn fixture(n:usize, a:u64,b:u64,c:u64,nt:u64,bits:u64)->Vec<Value> {
    let mut v=vec![[0;9];n];
    if n>0 {v[0][0]=a;}
    if n>1 {v[1][0]=b;v[1][1]=nt;v[1][2]=bits;}
    if n>2 {v[2][0]=c;}
    v
}
fn main() {
    for line in io::stdin().lock().lines() {
        let x:Vec<u64>=line.unwrap().split_whitespace().map(|x|x.parse().unwrap()).collect();
        assert_eq!(x.len(),8);
        let p=Probe {cap:x[4],optional_tag:x[7],..Default::default()};
        let input=fixture(x[0] as usize,x[1],x[2],x[3],x[5],x[6]);
        let mut out=[0x5a5a5a5a5a5a5a5a;7];
        decode(&input,&mut out,&p);
        println!("{}|{}",out.map(|x|x.to_string()).join(","),p.log.borrow().join(","));
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const NUM:u64=0x8000000000000002;
    fn invoke(n:usize, tag:u64, bits:u64, p:&Probe)->[u64;7] {
        let mut o=[0x5a5a5a5a5a5a5a5a;7]; decode(&fixture(n,0,NUM,0,tag,bits),&mut o,p);o
    }
    #[test] fn full_width_rounding() {
        for (bits,expected) in [(0,0),(1,0x3ff0000000000000),(9007199254740993,0x4340000000000000),(u64::MAX,0x43f0000000000000)] {
            assert_eq!(invoke(3,0,bits,&Probe::default())[6],expected);
        }
        assert_eq!(invoke(3,1,u64::MAX,&Probe::default())[6],0xbff0000000000000);
        assert_eq!(invoke(3,1,1<<63,&Probe::default())[6],0xc3e0000000000000);
    }
    #[test] fn float_payload_preserved() {
        for bits in [0x8000000000000000,0x7ff0000000000000,0xfff0000000000000,0x7ff8000000000001,0x7ff0000000000001] {
            assert_eq!(invoke(3,2,bits,&Probe::default())[6],bits);
        }
    }
    #[test] fn transfer_and_partial_write() {
        let p=Probe {cap:5,optional_tag:1,..Default::default()};
        assert_eq!(invoke(3,0,1,&p),[1,444,5,111,222,333,0x3ff0000000000000]);
        assert_eq!(*p.log.borrow(),["map","optional","rest:3:3"]);
        let p=Probe {cap:5,optional_tag:1,..Default::default()};
        assert_eq!(invoke(4,0,1,&p),[2,1004,5,111,222,333,0x3ff0000000000000]);
        assert_eq!(*p.log.borrow(),["map","optional","length:4:true","drop-complete","free:111:200:0","rest:3:4"]);
    }
    #[test] fn errors_precede_excess_length() {
        let p=Probe {cap:0x8000000000000001,..Default::default()};
        assert_eq!(invoke(4,0,1,&p)[..2],[2,111]);
        assert_eq!(*p.log.borrow(),["map","rest:1:4"]);
        let p=Probe {cap:5,optional_tag:2,..Default::default()};
        assert_eq!(invoke(4,0,1,&p)[..2],[2,444]);
        assert_eq!(*p.log.borrow(),["map","optional","free:111:200:0","rest:3:4"]);
    }
    #[test] fn unwind_ownership() {
        let cases:[(&str,usize,u64,&[&str]);5]=[
            ("map",3,NUM,&["map","rest:1:3"]),
            ("length:1:false",1,NUM,&["map","length:1:false","free:111:200:0","rest:1:1"]),
            ("invalid",3,0,&["map","invalid","drop-value","free:111:200:0","rest:2:3"]),
            ("optional",3,NUM,&["map","optional","free:111:200:0","rest:3:3"]),
            ("length:4:true",4,NUM,&["map","optional","length:4:true","drop-complete","free:111:200:0","rest:3:4"]),
        ];
        for (panic_at,n,b,expected) in cases {
            let p=Probe {cap:5,panic_at:Some(panic_at),..Default::default()};
            let mut o=[0;7];
            assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||decode(&fixture(n,0,b,0,0,1),&mut o,&p))).is_err());
            assert_eq!(*p.log.borrow(),expected);
        }
    }
}
