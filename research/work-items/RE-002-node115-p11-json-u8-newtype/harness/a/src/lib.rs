#![allow(dead_code,unused)]
use std::collections::*; use std::hint::black_box; use serde::ser::*; use serde::*;
use serde_json::ser::*;
type P<'a>=Compound<'a,&'a mut Vec<u8>,PrettyFormatter<'a>>;
type C<'a>=Compound<'a,&'a mut Vec<u8>,CompactFormatter>;
type R=serde_json::Result<()>;
pub struct Hx(pub [u8;20]);
impl std::fmt::Display for Hx { #[inline(never)] fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result { for b in self.0 { write!(f,"{b:02x}")?; } Ok(()) } }
impl Serialize for Hx { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { s.collect_str(self) } }
#[derive(Serialize)] pub struct W1(pub BTreeSet<u64>);
pub struct W2(pub BTreeSet<u64>);
impl Serialize for W2 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { s.collect_seq(self.0.iter()) } }
pub struct W3(pub BTreeSet<u64>);
impl Serialize for W3 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut q=s.serialize_seq(Some(self.0.len()))?; for x in &self.0 { q.serialize_element(x)?; } q.end() } }
pub struct W4(pub BTreeSet<u64>);
impl Serialize for W4 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { s.collect_seq(self.0.iter().copied()) } }
pub struct W5(pub BTreeMap<u64,()>);
impl Serialize for W5 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { s.collect_seq(self.0.keys()) } }
#[derive(Serialize)] pub struct W6(#[serde(serialize_with="sw6")] pub BTreeSet<u64>);
pub fn sw6<S:Serializer>(x:&BTreeSet<u64>,s:S)->Result<S::Ok,S::Error> { s.collect_seq(x) }
#[derive(Serialize)] #[serde(transparent)] pub struct W7 { pub a:BTreeSet<u64> }
pub struct U(pub u64); impl Serialize for U { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { s.serialize_u64(self.0) } }
impl PartialEq for U { fn eq(&self,o:&U)->bool{self.0==o.0} } impl Eq for U {} impl PartialOrd for U { fn partial_cmp(&self,o:&U)->Option<std::cmp::Ordering>{Some(self.cmp(o))} } impl Ord for U { fn cmp(&self,o:&U)->std::cmp::Ordering{self.0.cmp(&o.0)} }
#[derive(Serialize,PartialEq,Eq,PartialOrd,Ord)] pub struct UA(pub u64);
#[derive(Serialize,PartialEq,Eq,PartialOrd,Ord)] pub struct UB(pub UA);
#[derive(Serialize,PartialEq,Eq,PartialOrd,Ord)] pub struct UC(pub usize);
#[derive(Serialize,PartialEq,Eq,PartialOrd,Ord)] #[serde(transparent)] pub struct UD { pub a:u64 }
#[derive(PartialEq,Eq,PartialOrd,Ord)] pub struct UE(pub u64); impl Serialize for UE { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { self.0.serialize(s) } }
#[derive(PartialEq,Eq,PartialOrd,Ord)] pub struct UF(pub u64); impl Serialize for UF { #[inline] fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { s.serialize_u64(self.0) } }
pub struct MB8(pub u8); impl Serialize for MB8 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { s.serialize_u8(self.0) } }
#[derive(Serialize)] pub struct DB8(pub u8);
pub struct MB16(pub u16); impl Serialize for MB16 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { s.serialize_u16(self.0) } }
#[derive(Serialize)] pub struct DB16(pub u16);
pub struct MB32(pub u32); impl Serialize for MB32 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { s.serialize_u32(self.0) } }
#[derive(Serialize)] pub struct DB32(pub u32);
pub struct MBI(pub i64); impl Serialize for MBI { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { s.serialize_i64(self.0) } }
#[derive(Serialize)] pub struct DBI(pub i64);
pub struct MBF(pub f64); impl Serialize for MBF { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { s.serialize_f64(self.0) } }
#[derive(Serialize)] pub struct DBF(pub f64);
pub struct MBBo(pub bool); impl Serialize for MBBo { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { s.serialize_bool(self.0) } }
#[derive(Serialize)] pub struct DBBo(pub bool);

pub mod m0 { use super::*;
#[derive(Serialize)] pub struct S0 {pub field_0:Hx,pub field_1:Vec<Hx>,pub field_2:Option<Hx>,pub field_3:Vec<(Hx,u64)>,pub field_4:Vec<(Hx,String)>,pub field_5:BTreeMap<u64,Hx>}
#[inline(never)] pub fn go0(p:&S0)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc0(p:&S0)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S1 {pub field_0:BTreeMap<String,Hx>,pub field_1:BTreeSet<(u64,u64)>,pub field_2:Vec<(u64,u64)>,pub field_3:Vec<(String,u64)>,pub field_4:Vec<(u64,String)>,pub field_5:Vec<(u64,Vec<(u64,u64)>)>}
#[inline(never)] pub fn go1(p:&S1)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc1(p:&S1)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S2 {pub field_0:u64,pub field_1:i64,pub field_2:u32,pub field_3:u16,pub field_4:u8,pub field_5:i32}
#[inline(never)] pub fn go2(p:&S2)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc2(p:&S2)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S3 {pub field_0:f64,pub field_1:f32,pub field_2:bool,pub field_3:String,pub field_4:char,pub field_5:Option<u64>}
#[inline(never)] pub fn go3(p:&S3)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc3(p:&S3)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S4 {pub field_0:Option<i64>,pub field_1:Option<u32>,pub field_2:Option<u16>,pub field_3:Option<u8>,pub field_4:Option<f64>,pub field_5:Option<bool>}
#[inline(never)] pub fn go4(p:&S4)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc4(p:&S4)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S5 {pub field_0:Option<String>,pub field_1:Option<Vec<u64>>,pub field_2:Option<Vec<String>>,pub field_3:Vec<u64>,pub field_4:Vec<i64>,pub field_5:Vec<u32>}
#[inline(never)] pub fn go5(p:&S5)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc5(p:&S5)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S6 {pub field_0:Vec<u16>,pub field_1:Vec<u8>,pub field_2:Vec<f64>,pub field_3:Vec<bool>,pub field_4:Vec<String>,pub field_5:Vec<Option<u64>>}
#[inline(never)] pub fn go6(p:&S6)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc6(p:&S6)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S7 {pub field_0:Vec<Vec<u64>>,pub field_1:Vec<Vec<String>>,pub field_2:BTreeMap<u64,u64>,pub field_3:BTreeMap<String,u64>,pub field_4:BTreeMap<String,String>,pub field_5:BTreeMap<u64,String>}
#[inline(never)] pub fn go7(p:&S7)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc7(p:&S7)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S8 {pub field_0:BTreeMap<String,f64>,pub field_1:BTreeMap<u64,Vec<u64>>,pub field_2:BTreeSet<u64>,pub field_3:BTreeSet<String>,pub field_4:(u64,u64),pub field_5:(String,u64)}
#[inline(never)] pub fn go8(p:&S8)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc8(p:&S8)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S9 {pub field_0:Option<(u64,u64)>,pub field_1:[u64;2],pub field_2:[u8;20],pub field_3:[u8;32],pub field_4:Vec<[u8;20]>,pub field_5:Vec<(String,String)>}
#[inline(never)] pub fn go9(p:&S9)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc9(p:&S9)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S10 {pub field_0:Option<Option<u64>>,pub field_1:Option<UA>,pub field_2:Option<U>,pub field_3:Option<i128>,pub field_4:Option<u128>,pub field_5:Option<usize>}
#[inline(never)] pub fn go10(p:&S10)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc10(p:&S10)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S11 {pub field_0:Option<(u64,)>,pub field_1:Option<core::num::NonZeroU64>,pub field_2:MB8,pub field_3:Option<MB8>,pub field_4:Vec<MB8>,pub field_5:DB8}
#[inline(never)] pub fn go11(p:&S11)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc11(p:&S11)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S12 {pub field_0:Option<DB8>,pub field_1:Vec<DB8>,pub field_2:MB16,pub field_3:Option<MB16>,pub field_4:Vec<MB16>,pub field_5:DB16}
#[inline(never)] pub fn go12(p:&S12)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc12(p:&S12)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S13 {pub field_0:Option<DB16>,pub field_1:Vec<DB16>,pub field_2:MB32,pub field_3:Option<MB32>,pub field_4:Vec<MB32>,pub field_5:DB32}
#[inline(never)] pub fn go13(p:&S13)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc13(p:&S13)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S14 {pub field_0:Option<DB32>,pub field_1:Vec<DB32>,pub field_2:MBI,pub field_3:Option<MBI>,pub field_4:Vec<MBI>,pub field_5:DBI}
#[inline(never)] pub fn go14(p:&S14)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc14(p:&S14)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S15 {pub field_0:Option<DBI>,pub field_1:Vec<DBI>,pub field_2:MBF,pub field_3:Option<MBF>,pub field_4:Vec<MBF>,pub field_5:DBF}
#[inline(never)] pub fn go15(p:&S15)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc15(p:&S15)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S16 {pub field_0:Option<DBF>,pub field_1:Vec<DBF>,pub field_2:MBBo,pub field_3:Option<MBBo>,pub field_4:Vec<MBBo>,pub field_5:DBBo}
#[inline(never)] pub fn go16(p:&S16)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc16(p:&S16)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S17 {pub field_0:Option<DBBo>,pub field_1:Vec<DBBo>}
#[inline(never)] pub fn go17(p:&S17)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc17(p:&S17)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }
}
pub mod walk { use super::*;
#[inline(never)] pub fn w0(p:&BTreeMap<String,Hx>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w1(p:&BTreeMap<String,String>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w2(p:&BTreeMap<String,f64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w3(p:&BTreeMap<String,u64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w4(p:&BTreeMap<u64,Hx>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w5(p:&BTreeMap<u64,String>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w6(p:&BTreeMap<u64,Vec<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w7(p:&BTreeMap<u64,u64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w8(p:&BTreeSet<(u64,u64)>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w9(p:&BTreeSet<String>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w10(p:&BTreeSet<u64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
}
#[inline(never)] pub fn grow(n: usize) -> usize {
    let mut a: Vec<u64> = Vec::new(); let mut b: Vec<u32> = Vec::new(); let mut c: Vec<[u8; 3]> = Vec::new();
    let mut d: Vec<(u64, u64, u64)> = Vec::new(); let mut e: Vec<u16> = Vec::new();
    for i in 0..n { a.push(i as u64); b.push(i as u32); c.push([i as u8; 3]); d.push((i as u64, 1, 2)); e.push(i as u16); }
    a.reserve(n); b.reserve(n); c.reserve(n); d.reserve(n); e.reserve(n);
    black_box((&a, &b, &c, &d, &e)); a.len() + b.len() + c.len() + d.len() + e.len()
}

pub fn all() {black_box(grow as fn(_)->_);black_box(m0::go0 as fn(&_)->_);
black_box(m0::gc0 as fn(&_)->_);
black_box(m0::go1 as fn(&_)->_);
black_box(m0::gc1 as fn(&_)->_);
black_box(m0::go2 as fn(&_)->_);
black_box(m0::gc2 as fn(&_)->_);
black_box(m0::go3 as fn(&_)->_);
black_box(m0::gc3 as fn(&_)->_);
black_box(m0::go4 as fn(&_)->_);
black_box(m0::gc4 as fn(&_)->_);
black_box(m0::go5 as fn(&_)->_);
black_box(m0::gc5 as fn(&_)->_);
black_box(m0::go6 as fn(&_)->_);
black_box(m0::gc6 as fn(&_)->_);
black_box(m0::go7 as fn(&_)->_);
black_box(m0::gc7 as fn(&_)->_);
black_box(m0::go8 as fn(&_)->_);
black_box(m0::gc8 as fn(&_)->_);
black_box(m0::go9 as fn(&_)->_);
black_box(m0::gc9 as fn(&_)->_);
black_box(m0::go10 as fn(&_)->_);
black_box(m0::gc10 as fn(&_)->_);
black_box(m0::go11 as fn(&_)->_);
black_box(m0::gc11 as fn(&_)->_);
black_box(m0::go12 as fn(&_)->_);
black_box(m0::gc12 as fn(&_)->_);
black_box(m0::go13 as fn(&_)->_);
black_box(m0::gc13 as fn(&_)->_);
black_box(m0::go14 as fn(&_)->_);
black_box(m0::gc14 as fn(&_)->_);
black_box(m0::go15 as fn(&_)->_);
black_box(m0::gc15 as fn(&_)->_);
black_box(m0::go16 as fn(&_)->_);
black_box(m0::gc16 as fn(&_)->_);
black_box(m0::go17 as fn(&_)->_);
black_box(m0::gc17 as fn(&_)->_);
black_box(walk::w0 as fn(&_));
black_box(walk::w1 as fn(&_));
black_box(walk::w2 as fn(&_));
black_box(walk::w3 as fn(&_));
black_box(walk::w4 as fn(&_));
black_box(walk::w5 as fn(&_));
black_box(walk::w6 as fn(&_));
black_box(walk::w7 as fn(&_));
black_box(walk::w8 as fn(&_));
black_box(walk::w9 as fn(&_));
black_box(walk::w10 as fn(&_));}
