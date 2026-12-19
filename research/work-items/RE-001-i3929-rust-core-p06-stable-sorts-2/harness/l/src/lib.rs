#![allow(dead_code)]

use std::cell::Cell; use std::collections::{BTreeMap,BTreeSet}; use std::cmp::Ordering;
type U=ruint::aliases::U256;
#[derive(PartialEq,Eq,PartialOrd,Ord)]
pub enum Ek{A,B,C,D,E,F}
#[derive(PartialEq,Eq,PartialOrd,Ord)]
pub struct Eth{a:u64,b:u64,d:Ek,c:u64,e:[u8;32]}
#[derive(PartialEq,Eq,PartialOrd,Ord)]
pub struct Eth2{a:u64,b:u64,d:bool,c:u64,e:[u8;32]}
#[derive(PartialEq,Eq,PartialOrd,Ord)]
pub struct B3{a:[u8;20],b:Option<u64>,c:i64}
#[derive(PartialEq,Eq,PartialOrd,Ord)]
pub enum Mk{P(usize),S(usize)}
#[derive(PartialEq,Eq,PartialOrd,Ord)]
pub enum I5{A(usize),B(Mk),C(usize),D,E(bool)}
#[derive(PartialEq,Eq,PartialOrd,Ord,Clone,Copy)]
pub enum Op{N,S(u64)}
#[derive(PartialEq,Eq,PartialOrd,Ord,Clone,Copy)]
pub struct Ad([u8;20]);
#[derive(PartialEq,Eq,PartialOrd,Ord,Clone,Copy)]
pub struct Fy{f:F,y:u64}
#[derive(PartialEq,Eq,PartialOrd,Ord,Clone,Copy)]
pub struct Fz(F,u64);
#[derive(PartialEq,Eq,PartialOrd,Ord)]
pub struct SN{s:String,x:u64}
pub struct T3{s:String,v:u64,x:u64,r:NF<5>}
#[derive(PartialEq,Eq,PartialOrd,Ord,Clone,Copy)]
pub struct Dt{a:i32,b:u32,c:u32}
#[derive(PartialEq,Eq,PartialOrd,Ord,Clone,Copy)]
pub struct KT{d:Dt,v:u64}
#[derive(Clone,Copy)]
pub struct Fa(f64);
impl Fa{fn k(self)->u64{let b=self.0.to_bits(); if (b as i64)>=0 {b|(1<<63)} else {!b}}}
impl PartialEq for Fa{fn eq(&self,o:&Fa)->bool{self.k()==o.k()}} impl Eq for Fa{}
impl PartialOrd for Fa{fn partial_cmp(&self,o:&Fa)->Option<Ordering>{Some(self.cmp(o))}}
impl Ord for Fa{fn cmp(&self,o:&Fa)->Ordering{self.k().cmp(&o.k())}}
#[derive(Clone,Copy)]
pub struct Fb(f64);
impl Fb{fn k(self)->u64{let b=self.0.to_bits(); if self.0.is_sign_negative() {!b} else {b|(1<<63)}}}
impl PartialEq for Fb{fn eq(&self,o:&Fb)->bool{self.k()==o.k()}} impl Eq for Fb{}
impl PartialOrd for Fb{fn partial_cmp(&self,o:&Fb)->Option<Ordering>{Some(self.cmp(o))}}
impl Ord for Fb{fn cmp(&self,o:&Fb)->Ordering{self.k().cmp(&o.k())}}
#[derive(Clone,Copy)]
pub struct Fc(f64);
impl Fc{fn k(self)->u64{let b=self.0.to_bits(); if self.0.is_sign_positive() {b|(1<<63)} else {!b}}}
impl PartialEq for Fc{fn eq(&self,o:&Fc)->bool{self.k()==o.k()}} impl Eq for Fc{}
impl PartialOrd for Fc{fn partial_cmp(&self,o:&Fc)->Option<Ordering>{Some(self.cmp(o))}}
impl Ord for Fc{fn cmp(&self,o:&Fc)->Ordering{self.k().cmp(&o.k())}}
#[derive(Clone,Copy)]
pub struct Fd(f64);
impl Fd{fn k(self)->u64{let b=self.0.to_bits(); if b&(1<<63)==0 {b^(1<<63)} else {!b}}}
impl PartialEq for Fd{fn eq(&self,o:&Fd)->bool{self.k()==o.k()}} impl Eq for Fd{}
impl PartialOrd for Fd{fn partial_cmp(&self,o:&Fd)->Option<Ordering>{Some(self.cmp(o))}}
impl Ord for Fd{fn cmp(&self,o:&Fd)->Ordering{self.k().cmp(&o.k())}}
#[derive(Clone,Copy)]
pub struct F(f64);
impl F{fn k(self)->u64{let b=self.0.to_bits(); if b&(1<<63)==0 {b|(1<<63)} else {!b}}}
impl PartialEq for F{fn eq(&self,o:&F)->bool{self.k()==o.k()}} impl Eq for F{}
impl PartialOrd for F{fn partial_cmp(&self,o:&F)->Option<Ordering>{Some(self.cmp(o))}}
impl Ord for F{fn cmp(&self,o:&F)->Ordering{self.k().cmp(&o.k())}}
pub type V<const N:usize>=[u64;N];
pub struct NF<const N:usize>(Cell<u64>,[u64;N]);
macro_rules! so{($($n:ident $t:ty;)*)=>{$(#[inline(never)] pub fn $n(v:&mut Vec<$t>){v.sort()})*}}
macro_rules! sb{($($n:ident $t:ty,$f:expr;)*)=>{$(#[inline(never)] pub fn $n(v:&mut Vec<$t>){v.sort_by($f)})*}}
macro_rules! sk{($($n:ident $t:ty,$f:expr;)*)=>{$(#[inline(never)] pub fn $n(v:&mut Vec<$t>){v.sort_by_key($f)})*}}
macro_rules! bm{($($n:ident $k:ty,$v:ty;)*)=>{$(#[inline(never)] pub fn $n(v:Vec<($k,$v)>)->BTreeMap<$k,$v>{v.into_iter().collect()})*}}
macro_rules! bs{($($n:ident $k:ty;)*)=>{$(#[inline(never)] pub fn $n(v:Vec<$k>)->BTreeSet<$k>{v.into_iter().collect()})*}}
bm!{ mb2 (Ad,Op,i64),(); mf2 Fy,(); mb ([u8;20],Option<u64>,i64),(); mfa (Fa,u64),(); m1 Eth,V<9>; m1b Eth2,V<9>; m2 B3,(); m3 SN,NF<6>; m3b SN,NF<5>; m4 (F,u64),(); m5 U,V<4>; m6 I5,(); m7 KT,(); m8 (F,[u8;20]),();}
bs!{ s2 B3; s4 (F,u64); s6 I5; s7 KT; s8 (F,[u8;20]); s7b (Dt,u64);}
so!{ ob2 (Ad,Op,i64); of1 Fy; of2 Fz; of3 (F,(u64,)); ob1 ([u8;20],Option<u64>,i64); ofa (Fa,u64); ofb (Fb,u64); ofc (Fc,u64); ofd (Fd,u64); ofe (Fa,[u8;20]); o2 B3; o4 (F,u64); o6 I5; o7 KT; o7b (Dt,u64); o8 (F,[u8;20]); o4b (u64,F);}
sb!{ b5 (Ad,Op,i64),|a,b|a.cmp(b); b6 ([u8;20],Op,i64),|a,b|a.cmp(b); b7 (Ad,Op,i64),|a,b|a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)); 
 f1 Fy,|a,b|a.cmp(b); f2 Fy,|a,b|a.partial_cmp(b).unwrap(); f3 (f64,u64),|a,b|F(a.0).cmp(&F(b.0)).then(a.1.cmp(&b.1)); f4 (f64,u64),|a,b|(F(a.0),a.1).cmp(&(F(b.0),b.1)); f5 (f64,u64),|a,b|F(a.0).k().cmp(&F(b.0).k()).then_with(||a.1.cmp(&b.1)); f6 (f64,u64),|a,b|(F(a.0).k(),a.1).cmp(&(F(b.0).k(),b.1)); f7 (f64,u64),|a,b|(F(a.0).k(),a.1).partial_cmp(&(F(b.0).k(),b.1)).unwrap();
 ja (u64,u64,Op),|a,b|{let f=|x:&Op|match *x{Op::N=>0,Op::S(v)=>v}; f(&b.2).cmp(&f(&a.2))}; jb (u64,u64,Option<u64>),|a,b|b.2.as_ref().copied().unwrap_or(0).cmp(&a.2.as_ref().copied().unwrap_or(0)); jc (u64,u64,Option<u64>),|a,b|b.2.as_ref().unwrap_or(&0).cmp(a.2.as_ref().unwrap_or(&0)); jd (u64,u64,Option<u64>),|a,b|b.2.clone().unwrap_or_default().cmp(&a.2.clone().unwrap_or_default()); je (u64,(u64,Option<u64>)),|a,b|{let (_,(_,x))=*a; let (_,(_,y))=*b; y.unwrap_or(0).cmp(&x.unwrap_or(0))}; jf (u64,u64,Option<u64>),|a,b|b.2.unwrap_or(0).partial_cmp(&a.2.unwrap_or(0)).unwrap(); jg (u64,u64,Option<u64>),|a,b|(b.2.unwrap_or(0)).max(0).cmp(&a.2.unwrap_or(0).max(0)); fa1 (Fa,u64),|a,b|a.cmp(b); fa2 (Fb,u64),|a,b|a.cmp(b); fa3 (Fc,u64),|a,b|a.cmp(b); fa4 (Fd,u64),|a,b|a.cmp(b); fa5 (F,u64),|a,b|a.0.cmp(&b.0).then(a.1.cmp(&b.1)); fa6 (F,u64),|a,b|a.partial_cmp(b).unwrap(); fa7 (F,u64),|a,b|a.0.cmp(&b.0).then_with(||a.1.cmp(&b.1));
 b1 ([u8;20],Option<u64>,i64),|a,b|a.cmp(b); b2 ([u8;20],Option<u64>,i64),|a,b|a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)); b3 ([u8;20],Option<u64>,i64),|a,b|a.partial_cmp(b).unwrap(); b4 ([u8;20],Option<u64>,i64),|a,b|a.0.cmp(&b.0).then_with(||a.1.cmp(&b.1)).then_with(||a.2.cmp(&b.2));
 j6 (u64,u64,Option<u64>),|a,b|b.2.map_or(0,|x|x).cmp(&a.2.map_or(0,|x|x)); j7 (u64,u64,Option<u64>),|a,b|{let x=a.2.unwrap_or(0);let y=b.2.unwrap_or(0); y.cmp(&x)}; j8 (u64,u64,Option<u64>),|a,b|a.2.unwrap_or(0).cmp(&b.2.unwrap_or(0)).reverse(); j9 (u64,u64,Option<u64>),|a,b|b.2.cmp(&a.2);
 c3 T3,|a,b|a.s.cmp(&b.s).then(a.x.cmp(&b.x)); c3b T3,|a,b|(&a.s,a.x).cmp(&(&b.s,b.x)); c2 B3,|a,b|a.cmp(b); c4 (F,u64),|a,b|a.cmp(b); c6 I5,|a,b|a.cmp(b); c7 KT,|a,b|a.cmp(b); c7b (Dt,u64),|a,b|a.cmp(b); c8 (F,[u8;20]),|a,b|a.cmp(b);
 c5 (U,V<4>),|a,b|a.0.cmp(&b.0);
 j2 ((u64,u64),Option<u64>),|a,b|b.1.unwrap_or(0).cmp(&a.1.unwrap_or(0)); j3 (&str,Option<u64>),|a,b|b.1.unwrap_or(0).cmp(&a.1.unwrap_or(0)); j4 (u64,u64,Option<u64>),|a,b|b.2.unwrap_or_default().partial_cmp(&a.2.unwrap_or_default()).unwrap(); j5 (u64,u64,Option<f64>),|a,b|b.2.map(|x|x.to_bits()).unwrap_or(0).cmp(&a.2.map(|x|x.to_bits()).unwrap_or(0)); j1 (u64,u64,Option<u64>),|a,b|b.2.unwrap_or(0).cmp(&a.2.unwrap_or(0)); }
sk!{ ka (f64,u64),|a|(F(a.0).k(),a.1); kb (u64,u64,Option<u64>),|a|std::cmp::Reverse(a.2.unwrap_or_default()); k4 (f64,u64),|a|(F(a.0),a.1); k8 (f64,[u8;20]),|a|(F(a.0),a.1); k3 ((u64,u64),Option<u64>),|a|std::cmp::Reverse(a.1.unwrap_or(0)); kj (u64,u64,Option<u64>),|a|std::cmp::Reverse(a.2.unwrap_or(0)); }
