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

pub mod m0 { use super::*;
#[derive(Serialize)] pub struct S0 {pub field_0:u8,pub field_1:Option<u8>,pub field_2:Vec<u8>,pub field_3:VecDeque<u8>,pub field_4:Vec<Option<u8>>,pub field_5:Option<Vec<u8>>}
#[inline(never)] pub fn go0(p:&S0)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc0(p:&S0)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S1 {pub field_0:Vec<Vec<u8>>,pub field_1:u16,pub field_2:Option<u16>,pub field_3:Vec<u16>,pub field_4:VecDeque<u16>,pub field_5:Vec<Option<u16>>}
#[inline(never)] pub fn go1(p:&S1)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc1(p:&S1)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S2 {pub field_0:Option<Vec<u16>>,pub field_1:Vec<Vec<u16>>,pub field_2:u32,pub field_3:Option<u32>,pub field_4:Vec<u32>,pub field_5:VecDeque<u32>}
#[inline(never)] pub fn go2(p:&S2)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc2(p:&S2)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S3 {pub field_0:Vec<Option<u32>>,pub field_1:Option<Vec<u32>>,pub field_2:Vec<Vec<u32>>,pub field_3:u64,pub field_4:Option<u64>,pub field_5:Vec<u64>}
#[inline(never)] pub fn go3(p:&S3)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc3(p:&S3)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S4 {pub field_0:VecDeque<u64>,pub field_1:Vec<Option<u64>>,pub field_2:Option<Vec<u64>>,pub field_3:Vec<Vec<u64>>,pub field_4:i32,pub field_5:Option<i32>}
#[inline(never)] pub fn go4(p:&S4)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc4(p:&S4)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S5 {pub field_0:Vec<i32>,pub field_1:VecDeque<i32>,pub field_2:Vec<Option<i32>>,pub field_3:Option<Vec<i32>>,pub field_4:Vec<Vec<i32>>,pub field_5:i64}
#[inline(never)] pub fn go5(p:&S5)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc5(p:&S5)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S6 {pub field_0:Option<i64>,pub field_1:Vec<i64>,pub field_2:VecDeque<i64>,pub field_3:Vec<Option<i64>>,pub field_4:Option<Vec<i64>>,pub field_5:Vec<Vec<i64>>}
#[inline(never)] pub fn go6(p:&S6)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc6(p:&S6)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S7 {pub field_0:f64,pub field_1:Option<f64>,pub field_2:Vec<f64>,pub field_3:VecDeque<f64>,pub field_4:Vec<Option<f64>>,pub field_5:Option<Vec<f64>>}
#[inline(never)] pub fn go7(p:&S7)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc7(p:&S7)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S8 {pub field_0:Vec<Vec<f64>>,pub field_1:bool,pub field_2:Option<bool>,pub field_3:Vec<bool>,pub field_4:VecDeque<bool>,pub field_5:Vec<Option<bool>>}
#[inline(never)] pub fn go8(p:&S8)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc8(p:&S8)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S9 {pub field_0:Option<Vec<bool>>,pub field_1:Vec<Vec<bool>>,pub field_2:String,pub field_3:Option<String>,pub field_4:Vec<String>,pub field_5:VecDeque<String>}
#[inline(never)] pub fn go9(p:&S9)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc9(p:&S9)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S10 {pub field_0:Vec<Option<String>>,pub field_1:Option<Vec<String>>,pub field_2:Vec<Vec<String>>,pub field_3:u128,pub field_4:Option<u128>,pub field_5:Vec<u128>}
#[inline(never)] pub fn go10(p:&S10)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc10(p:&S10)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S11 {pub field_0:VecDeque<u128>,pub field_1:Vec<Option<u128>>,pub field_2:Option<Vec<u128>>,pub field_3:Vec<Vec<u128>>,pub field_4:char,pub field_5:Option<char>}
#[inline(never)] pub fn go11(p:&S11)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc11(p:&S11)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S12 {pub field_0:Vec<char>,pub field_1:VecDeque<char>,pub field_2:Vec<Option<char>>,pub field_3:Option<Vec<char>>,pub field_4:Vec<Vec<char>>,pub field_5:BTreeSet<u8>}
#[inline(never)] pub fn go12(p:&S12)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc12(p:&S12)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S13 {pub field_0:BTreeSet<u16>,pub field_1:BTreeSet<u32>,pub field_2:BTreeSet<u64>,pub field_3:BTreeSet<String>,pub field_4:BTreeSet<i64>,pub field_5:BTreeMap<u8,u8>}
#[inline(never)] pub fn go13(p:&S13)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc13(p:&S13)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S14 {pub field_0:BTreeMap<u8,Vec<u8>>,pub field_1:BTreeMap<u8,Option<u8>>,pub field_2:Vec<BTreeMap<u8,u8>>,pub field_3:BTreeMap<u8,u16>,pub field_4:BTreeMap<u8,Vec<u16>>,pub field_5:BTreeMap<u8,Option<u16>>}
#[inline(never)] pub fn go14(p:&S14)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc14(p:&S14)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S15 {pub field_0:Vec<BTreeMap<u8,u16>>,pub field_1:BTreeMap<u8,u32>,pub field_2:BTreeMap<u8,Vec<u32>>,pub field_3:BTreeMap<u8,Option<u32>>,pub field_4:Vec<BTreeMap<u8,u32>>,pub field_5:BTreeMap<u8,u64>}
#[inline(never)] pub fn go15(p:&S15)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc15(p:&S15)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S16 {pub field_0:BTreeMap<u8,Vec<u64>>,pub field_1:BTreeMap<u8,Option<u64>>,pub field_2:Vec<BTreeMap<u8,u64>>,pub field_3:BTreeMap<u8,i32>,pub field_4:BTreeMap<u8,Vec<i32>>,pub field_5:BTreeMap<u8,Option<i32>>}
#[inline(never)] pub fn go16(p:&S16)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc16(p:&S16)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S17 {pub field_0:Vec<BTreeMap<u8,i32>>,pub field_1:BTreeMap<u8,i64>,pub field_2:BTreeMap<u8,Vec<i64>>,pub field_3:BTreeMap<u8,Option<i64>>,pub field_4:Vec<BTreeMap<u8,i64>>,pub field_5:BTreeMap<u8,f64>}
#[inline(never)] pub fn go17(p:&S17)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc17(p:&S17)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S18 {pub field_0:BTreeMap<u8,Vec<f64>>,pub field_1:BTreeMap<u8,Option<f64>>,pub field_2:Vec<BTreeMap<u8,f64>>,pub field_3:BTreeMap<u8,bool>,pub field_4:BTreeMap<u8,Vec<bool>>,pub field_5:BTreeMap<u8,Option<bool>>}
#[inline(never)] pub fn go18(p:&S18)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc18(p:&S18)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S19 {pub field_0:Vec<BTreeMap<u8,bool>>,pub field_1:BTreeMap<u8,String>,pub field_2:BTreeMap<u8,Vec<String>>,pub field_3:BTreeMap<u8,Option<String>>,pub field_4:Vec<BTreeMap<u8,String>>,pub field_5:BTreeMap<u8,u128>}
#[inline(never)] pub fn go19(p:&S19)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc19(p:&S19)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S20 {pub field_0:BTreeMap<u8,Vec<u128>>,pub field_1:BTreeMap<u8,Option<u128>>,pub field_2:Vec<BTreeMap<u8,u128>>,pub field_3:BTreeMap<u8,char>,pub field_4:BTreeMap<u8,Vec<char>>,pub field_5:BTreeMap<u8,Option<char>>}
#[inline(never)] pub fn go20(p:&S20)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc20(p:&S20)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S21 {pub field_0:Vec<BTreeMap<u8,char>>,pub field_1:BTreeMap<u16,u8>,pub field_2:BTreeMap<u16,Vec<u8>>,pub field_3:BTreeMap<u16,Option<u8>>,pub field_4:Vec<BTreeMap<u16,u8>>,pub field_5:BTreeMap<u16,u16>}
#[inline(never)] pub fn go21(p:&S21)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc21(p:&S21)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S22 {pub field_0:BTreeMap<u16,Vec<u16>>,pub field_1:BTreeMap<u16,Option<u16>>,pub field_2:Vec<BTreeMap<u16,u16>>,pub field_3:BTreeMap<u16,u32>,pub field_4:BTreeMap<u16,Vec<u32>>,pub field_5:BTreeMap<u16,Option<u32>>}
#[inline(never)] pub fn go22(p:&S22)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc22(p:&S22)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S23 {pub field_0:Vec<BTreeMap<u16,u32>>,pub field_1:BTreeMap<u16,u64>,pub field_2:BTreeMap<u16,Vec<u64>>,pub field_3:BTreeMap<u16,Option<u64>>,pub field_4:Vec<BTreeMap<u16,u64>>,pub field_5:BTreeMap<u16,i32>}
#[inline(never)] pub fn go23(p:&S23)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc23(p:&S23)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S24 {pub field_0:BTreeMap<u16,Vec<i32>>,pub field_1:BTreeMap<u16,Option<i32>>,pub field_2:Vec<BTreeMap<u16,i32>>,pub field_3:BTreeMap<u16,i64>,pub field_4:BTreeMap<u16,Vec<i64>>,pub field_5:BTreeMap<u16,Option<i64>>}
#[inline(never)] pub fn go24(p:&S24)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc24(p:&S24)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S25 {pub field_0:Vec<BTreeMap<u16,i64>>,pub field_1:BTreeMap<u16,f64>,pub field_2:BTreeMap<u16,Vec<f64>>,pub field_3:BTreeMap<u16,Option<f64>>,pub field_4:Vec<BTreeMap<u16,f64>>,pub field_5:BTreeMap<u16,bool>}
#[inline(never)] pub fn go25(p:&S25)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc25(p:&S25)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S26 {pub field_0:BTreeMap<u16,Vec<bool>>,pub field_1:BTreeMap<u16,Option<bool>>,pub field_2:Vec<BTreeMap<u16,bool>>,pub field_3:BTreeMap<u16,String>,pub field_4:BTreeMap<u16,Vec<String>>,pub field_5:BTreeMap<u16,Option<String>>}
#[inline(never)] pub fn go26(p:&S26)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc26(p:&S26)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S27 {pub field_0:Vec<BTreeMap<u16,String>>,pub field_1:BTreeMap<u16,u128>,pub field_2:BTreeMap<u16,Vec<u128>>,pub field_3:BTreeMap<u16,Option<u128>>,pub field_4:Vec<BTreeMap<u16,u128>>,pub field_5:BTreeMap<u16,char>}
#[inline(never)] pub fn go27(p:&S27)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc27(p:&S27)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S28 {pub field_0:BTreeMap<u16,Vec<char>>,pub field_1:BTreeMap<u16,Option<char>>,pub field_2:Vec<BTreeMap<u16,char>>,pub field_3:BTreeMap<u32,u8>,pub field_4:BTreeMap<u32,Vec<u8>>,pub field_5:BTreeMap<u32,Option<u8>>}
#[inline(never)] pub fn go28(p:&S28)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc28(p:&S28)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S29 {pub field_0:Vec<BTreeMap<u32,u8>>,pub field_1:BTreeMap<u32,u16>,pub field_2:BTreeMap<u32,Vec<u16>>,pub field_3:BTreeMap<u32,Option<u16>>,pub field_4:Vec<BTreeMap<u32,u16>>,pub field_5:BTreeMap<u32,u32>}
#[inline(never)] pub fn go29(p:&S29)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc29(p:&S29)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S30 {pub field_0:BTreeMap<u32,Vec<u32>>,pub field_1:BTreeMap<u32,Option<u32>>,pub field_2:Vec<BTreeMap<u32,u32>>,pub field_3:BTreeMap<u32,u64>,pub field_4:BTreeMap<u32,Vec<u64>>,pub field_5:BTreeMap<u32,Option<u64>>}
#[inline(never)] pub fn go30(p:&S30)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc30(p:&S30)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S31 {pub field_0:Vec<BTreeMap<u32,u64>>,pub field_1:BTreeMap<u32,i32>,pub field_2:BTreeMap<u32,Vec<i32>>,pub field_3:BTreeMap<u32,Option<i32>>,pub field_4:Vec<BTreeMap<u32,i32>>,pub field_5:BTreeMap<u32,i64>}
#[inline(never)] pub fn go31(p:&S31)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc31(p:&S31)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S32 {pub field_0:BTreeMap<u32,Vec<i64>>,pub field_1:BTreeMap<u32,Option<i64>>,pub field_2:Vec<BTreeMap<u32,i64>>,pub field_3:BTreeMap<u32,f64>,pub field_4:BTreeMap<u32,Vec<f64>>,pub field_5:BTreeMap<u32,Option<f64>>}
#[inline(never)] pub fn go32(p:&S32)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc32(p:&S32)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S33 {pub field_0:Vec<BTreeMap<u32,f64>>,pub field_1:BTreeMap<u32,bool>,pub field_2:BTreeMap<u32,Vec<bool>>,pub field_3:BTreeMap<u32,Option<bool>>,pub field_4:Vec<BTreeMap<u32,bool>>,pub field_5:BTreeMap<u32,String>}
#[inline(never)] pub fn go33(p:&S33)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc33(p:&S33)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S34 {pub field_0:BTreeMap<u32,Vec<String>>,pub field_1:BTreeMap<u32,Option<String>>,pub field_2:Vec<BTreeMap<u32,String>>,pub field_3:BTreeMap<u32,u128>,pub field_4:BTreeMap<u32,Vec<u128>>,pub field_5:BTreeMap<u32,Option<u128>>}
#[inline(never)] pub fn go34(p:&S34)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc34(p:&S34)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S35 {pub field_0:Vec<BTreeMap<u32,u128>>,pub field_1:BTreeMap<u32,char>,pub field_2:BTreeMap<u32,Vec<char>>,pub field_3:BTreeMap<u32,Option<char>>,pub field_4:Vec<BTreeMap<u32,char>>,pub field_5:BTreeMap<u64,u8>}
#[inline(never)] pub fn go35(p:&S35)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc35(p:&S35)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S36 {pub field_0:BTreeMap<u64,Vec<u8>>,pub field_1:BTreeMap<u64,Option<u8>>,pub field_2:Vec<BTreeMap<u64,u8>>,pub field_3:BTreeMap<u64,u16>,pub field_4:BTreeMap<u64,Vec<u16>>,pub field_5:BTreeMap<u64,Option<u16>>}
#[inline(never)] pub fn go36(p:&S36)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc36(p:&S36)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S37 {pub field_0:Vec<BTreeMap<u64,u16>>,pub field_1:BTreeMap<u64,u32>,pub field_2:BTreeMap<u64,Vec<u32>>,pub field_3:BTreeMap<u64,Option<u32>>,pub field_4:Vec<BTreeMap<u64,u32>>,pub field_5:BTreeMap<u64,u64>}
#[inline(never)] pub fn go37(p:&S37)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc37(p:&S37)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S38 {pub field_0:BTreeMap<u64,Vec<u64>>,pub field_1:BTreeMap<u64,Option<u64>>,pub field_2:Vec<BTreeMap<u64,u64>>,pub field_3:BTreeMap<u64,i32>,pub field_4:BTreeMap<u64,Vec<i32>>,pub field_5:BTreeMap<u64,Option<i32>>}
#[inline(never)] pub fn go38(p:&S38)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc38(p:&S38)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S39 {pub field_0:Vec<BTreeMap<u64,i32>>,pub field_1:BTreeMap<u64,i64>,pub field_2:BTreeMap<u64,Vec<i64>>,pub field_3:BTreeMap<u64,Option<i64>>,pub field_4:Vec<BTreeMap<u64,i64>>,pub field_5:BTreeMap<u64,f64>}
#[inline(never)] pub fn go39(p:&S39)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc39(p:&S39)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S40 {pub field_0:BTreeMap<u64,Vec<f64>>,pub field_1:BTreeMap<u64,Option<f64>>,pub field_2:Vec<BTreeMap<u64,f64>>,pub field_3:BTreeMap<u64,bool>,pub field_4:BTreeMap<u64,Vec<bool>>,pub field_5:BTreeMap<u64,Option<bool>>}
#[inline(never)] pub fn go40(p:&S40)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc40(p:&S40)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S41 {pub field_0:Vec<BTreeMap<u64,bool>>,pub field_1:BTreeMap<u64,String>,pub field_2:BTreeMap<u64,Vec<String>>,pub field_3:BTreeMap<u64,Option<String>>,pub field_4:Vec<BTreeMap<u64,String>>,pub field_5:BTreeMap<u64,u128>}
#[inline(never)] pub fn go41(p:&S41)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc41(p:&S41)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S42 {pub field_0:BTreeMap<u64,Vec<u128>>,pub field_1:BTreeMap<u64,Option<u128>>,pub field_2:Vec<BTreeMap<u64,u128>>,pub field_3:BTreeMap<u64,char>,pub field_4:BTreeMap<u64,Vec<char>>,pub field_5:BTreeMap<u64,Option<char>>}
#[inline(never)] pub fn go42(p:&S42)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc42(p:&S42)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S43 {pub field_0:Vec<BTreeMap<u64,char>>,pub field_1:BTreeMap<String,u8>,pub field_2:BTreeMap<String,Vec<u8>>,pub field_3:BTreeMap<String,Option<u8>>,pub field_4:Vec<BTreeMap<String,u8>>,pub field_5:BTreeMap<String,u16>}
#[inline(never)] pub fn go43(p:&S43)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc43(p:&S43)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S44 {pub field_0:BTreeMap<String,Vec<u16>>,pub field_1:BTreeMap<String,Option<u16>>,pub field_2:Vec<BTreeMap<String,u16>>,pub field_3:BTreeMap<String,u32>,pub field_4:BTreeMap<String,Vec<u32>>,pub field_5:BTreeMap<String,Option<u32>>}
#[inline(never)] pub fn go44(p:&S44)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc44(p:&S44)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S45 {pub field_0:Vec<BTreeMap<String,u32>>,pub field_1:BTreeMap<String,u64>,pub field_2:BTreeMap<String,Vec<u64>>,pub field_3:BTreeMap<String,Option<u64>>,pub field_4:Vec<BTreeMap<String,u64>>,pub field_5:BTreeMap<String,i32>}
#[inline(never)] pub fn go45(p:&S45)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc45(p:&S45)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S46 {pub field_0:BTreeMap<String,Vec<i32>>,pub field_1:BTreeMap<String,Option<i32>>,pub field_2:Vec<BTreeMap<String,i32>>,pub field_3:BTreeMap<String,i64>,pub field_4:BTreeMap<String,Vec<i64>>,pub field_5:BTreeMap<String,Option<i64>>}
#[inline(never)] pub fn go46(p:&S46)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc46(p:&S46)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S47 {pub field_0:Vec<BTreeMap<String,i64>>,pub field_1:BTreeMap<String,f64>,pub field_2:BTreeMap<String,Vec<f64>>,pub field_3:BTreeMap<String,Option<f64>>,pub field_4:Vec<BTreeMap<String,f64>>,pub field_5:BTreeMap<String,bool>}
#[inline(never)] pub fn go47(p:&S47)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc47(p:&S47)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S48 {pub field_0:BTreeMap<String,Vec<bool>>,pub field_1:BTreeMap<String,Option<bool>>,pub field_2:Vec<BTreeMap<String,bool>>,pub field_3:BTreeMap<String,String>,pub field_4:BTreeMap<String,Vec<String>>,pub field_5:BTreeMap<String,Option<String>>}
#[inline(never)] pub fn go48(p:&S48)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc48(p:&S48)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S49 {pub field_0:Vec<BTreeMap<String,String>>,pub field_1:BTreeMap<String,u128>,pub field_2:BTreeMap<String,Vec<u128>>,pub field_3:BTreeMap<String,Option<u128>>,pub field_4:Vec<BTreeMap<String,u128>>,pub field_5:BTreeMap<String,char>}
#[inline(never)] pub fn go49(p:&S49)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc49(p:&S49)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S50 {pub field_0:BTreeMap<String,Vec<char>>,pub field_1:BTreeMap<String,Option<char>>,pub field_2:Vec<BTreeMap<String,char>>,pub field_3:BTreeMap<i64,u8>,pub field_4:BTreeMap<i64,Vec<u8>>,pub field_5:BTreeMap<i64,Option<u8>>}
#[inline(never)] pub fn go50(p:&S50)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc50(p:&S50)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S51 {pub field_0:Vec<BTreeMap<i64,u8>>,pub field_1:BTreeMap<i64,u16>,pub field_2:BTreeMap<i64,Vec<u16>>,pub field_3:BTreeMap<i64,Option<u16>>,pub field_4:Vec<BTreeMap<i64,u16>>,pub field_5:BTreeMap<i64,u32>}
#[inline(never)] pub fn go51(p:&S51)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc51(p:&S51)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S52 {pub field_0:BTreeMap<i64,Vec<u32>>,pub field_1:BTreeMap<i64,Option<u32>>,pub field_2:Vec<BTreeMap<i64,u32>>,pub field_3:BTreeMap<i64,u64>,pub field_4:BTreeMap<i64,Vec<u64>>,pub field_5:BTreeMap<i64,Option<u64>>}
#[inline(never)] pub fn go52(p:&S52)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc52(p:&S52)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S53 {pub field_0:Vec<BTreeMap<i64,u64>>,pub field_1:BTreeMap<i64,i32>,pub field_2:BTreeMap<i64,Vec<i32>>,pub field_3:BTreeMap<i64,Option<i32>>,pub field_4:Vec<BTreeMap<i64,i32>>,pub field_5:BTreeMap<i64,i64>}
#[inline(never)] pub fn go53(p:&S53)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc53(p:&S53)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S54 {pub field_0:BTreeMap<i64,Vec<i64>>,pub field_1:BTreeMap<i64,Option<i64>>,pub field_2:Vec<BTreeMap<i64,i64>>,pub field_3:BTreeMap<i64,f64>,pub field_4:BTreeMap<i64,Vec<f64>>,pub field_5:BTreeMap<i64,Option<f64>>}
#[inline(never)] pub fn go54(p:&S54)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc54(p:&S54)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S55 {pub field_0:Vec<BTreeMap<i64,f64>>,pub field_1:BTreeMap<i64,bool>,pub field_2:BTreeMap<i64,Vec<bool>>,pub field_3:BTreeMap<i64,Option<bool>>,pub field_4:Vec<BTreeMap<i64,bool>>,pub field_5:BTreeMap<i64,String>}
#[inline(never)] pub fn go55(p:&S55)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc55(p:&S55)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S56 {pub field_0:BTreeMap<i64,Vec<String>>,pub field_1:BTreeMap<i64,Option<String>>,pub field_2:Vec<BTreeMap<i64,String>>,pub field_3:BTreeMap<i64,u128>,pub field_4:BTreeMap<i64,Vec<u128>>,pub field_5:BTreeMap<i64,Option<u128>>}
#[inline(never)] pub fn go56(p:&S56)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc56(p:&S56)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S57 {pub field_0:Vec<BTreeMap<i64,u128>>,pub field_1:BTreeMap<i64,char>,pub field_2:BTreeMap<i64,Vec<char>>,pub field_3:BTreeMap<i64,Option<char>>,pub field_4:Vec<BTreeMap<i64,char>>,pub field_5:Hx}
#[inline(never)] pub fn go57(p:&S57)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc57(p:&S57)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S58 {pub field_0:Vec<Hx>,pub field_1:Option<Hx>,pub field_2:Vec<(Hx,u64)>,pub field_3:Vec<(Hx,String)>,pub field_4:BTreeMap<u64,Hx>,pub field_5:BTreeMap<String,Hx>}
#[inline(never)] pub fn go58(p:&S58)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc58(p:&S58)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S59 {pub field_0:BTreeSet<(u64,u64)>,pub field_1:Vec<(u64,u64)>,pub field_2:Vec<(String,u64)>,pub field_3:Vec<(u64,String)>,pub field_4:Vec<(u64,Vec<(u64,u64)>)>,pub field_5:BTreeSet<UA>}
#[inline(never)] pub fn go59(p:&S59)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc59(p:&S59)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S60 {pub field_0:BTreeSet<UB>,pub field_1:BTreeSet<UC>,pub field_2:BTreeSet<UD>,pub field_3:BTreeSet<UE>,pub field_4:BTreeSet<UF>,pub field_5:BTreeSet<usize>}
#[inline(never)] pub fn go60(p:&S60)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc60(p:&S60)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }
}
pub mod walk { use super::*;
#[inline(never)] pub fn w0(p:&BTreeMap<String,Hx>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w1(p:&BTreeMap<String,Option<String>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w2(p:&BTreeMap<String,Option<bool>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w3(p:&BTreeMap<String,Option<char>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w4(p:&BTreeMap<String,Option<f64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w5(p:&BTreeMap<String,Option<i32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w6(p:&BTreeMap<String,Option<i64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w7(p:&BTreeMap<String,Option<u128>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w8(p:&BTreeMap<String,Option<u16>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w9(p:&BTreeMap<String,Option<u32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w10(p:&BTreeMap<String,Option<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w11(p:&BTreeMap<String,Option<u8>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w12(p:&BTreeMap<String,String>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w13(p:&BTreeMap<String,Vec<String>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w14(p:&BTreeMap<String,Vec<bool>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w15(p:&BTreeMap<String,Vec<char>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w16(p:&BTreeMap<String,Vec<f64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w17(p:&BTreeMap<String,Vec<i32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w18(p:&BTreeMap<String,Vec<i64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w19(p:&BTreeMap<String,Vec<u128>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w20(p:&BTreeMap<String,Vec<u16>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w21(p:&BTreeMap<String,Vec<u32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w22(p:&BTreeMap<String,Vec<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w23(p:&BTreeMap<String,Vec<u8>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w24(p:&BTreeMap<String,bool>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w25(p:&BTreeMap<String,char>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w26(p:&BTreeMap<String,f64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w27(p:&BTreeMap<String,i32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w28(p:&BTreeMap<String,i64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w29(p:&BTreeMap<String,u128>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w30(p:&BTreeMap<String,u16>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w31(p:&BTreeMap<String,u32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w32(p:&BTreeMap<String,u64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w33(p:&BTreeMap<String,u8>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w34(p:&BTreeMap<i64,Option<String>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w35(p:&BTreeMap<i64,Option<bool>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w36(p:&BTreeMap<i64,Option<char>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w37(p:&BTreeMap<i64,Option<f64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w38(p:&BTreeMap<i64,Option<i32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w39(p:&BTreeMap<i64,Option<i64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w40(p:&BTreeMap<i64,Option<u128>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w41(p:&BTreeMap<i64,Option<u16>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w42(p:&BTreeMap<i64,Option<u32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w43(p:&BTreeMap<i64,Option<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w44(p:&BTreeMap<i64,Option<u8>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w45(p:&BTreeMap<i64,String>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w46(p:&BTreeMap<i64,Vec<String>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w47(p:&BTreeMap<i64,Vec<bool>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w48(p:&BTreeMap<i64,Vec<char>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w49(p:&BTreeMap<i64,Vec<f64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w50(p:&BTreeMap<i64,Vec<i32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w51(p:&BTreeMap<i64,Vec<i64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w52(p:&BTreeMap<i64,Vec<u128>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w53(p:&BTreeMap<i64,Vec<u16>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w54(p:&BTreeMap<i64,Vec<u32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w55(p:&BTreeMap<i64,Vec<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w56(p:&BTreeMap<i64,Vec<u8>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w57(p:&BTreeMap<i64,bool>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w58(p:&BTreeMap<i64,char>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w59(p:&BTreeMap<i64,f64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w60(p:&BTreeMap<i64,i32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w61(p:&BTreeMap<i64,i64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w62(p:&BTreeMap<i64,u128>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w63(p:&BTreeMap<i64,u16>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w64(p:&BTreeMap<i64,u32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w65(p:&BTreeMap<i64,u64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w66(p:&BTreeMap<i64,u8>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w67(p:&BTreeMap<u16,Option<String>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w68(p:&BTreeMap<u16,Option<bool>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w69(p:&BTreeMap<u16,Option<char>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w70(p:&BTreeMap<u16,Option<f64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w71(p:&BTreeMap<u16,Option<i32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w72(p:&BTreeMap<u16,Option<i64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w73(p:&BTreeMap<u16,Option<u128>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w74(p:&BTreeMap<u16,Option<u16>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w75(p:&BTreeMap<u16,Option<u32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w76(p:&BTreeMap<u16,Option<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w77(p:&BTreeMap<u16,Option<u8>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w78(p:&BTreeMap<u16,String>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w79(p:&BTreeMap<u16,Vec<String>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w80(p:&BTreeMap<u16,Vec<bool>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w81(p:&BTreeMap<u16,Vec<char>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w82(p:&BTreeMap<u16,Vec<f64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w83(p:&BTreeMap<u16,Vec<i32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w84(p:&BTreeMap<u16,Vec<i64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w85(p:&BTreeMap<u16,Vec<u128>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w86(p:&BTreeMap<u16,Vec<u16>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w87(p:&BTreeMap<u16,Vec<u32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w88(p:&BTreeMap<u16,Vec<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w89(p:&BTreeMap<u16,Vec<u8>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w90(p:&BTreeMap<u16,bool>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w91(p:&BTreeMap<u16,char>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w92(p:&BTreeMap<u16,f64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w93(p:&BTreeMap<u16,i32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w94(p:&BTreeMap<u16,i64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w95(p:&BTreeMap<u16,u128>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w96(p:&BTreeMap<u16,u16>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w97(p:&BTreeMap<u16,u32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w98(p:&BTreeMap<u16,u64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w99(p:&BTreeMap<u16,u8>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w100(p:&BTreeMap<u32,Option<String>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w101(p:&BTreeMap<u32,Option<bool>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w102(p:&BTreeMap<u32,Option<char>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w103(p:&BTreeMap<u32,Option<f64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w104(p:&BTreeMap<u32,Option<i32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w105(p:&BTreeMap<u32,Option<i64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w106(p:&BTreeMap<u32,Option<u128>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w107(p:&BTreeMap<u32,Option<u16>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w108(p:&BTreeMap<u32,Option<u32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w109(p:&BTreeMap<u32,Option<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w110(p:&BTreeMap<u32,Option<u8>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w111(p:&BTreeMap<u32,String>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w112(p:&BTreeMap<u32,Vec<String>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w113(p:&BTreeMap<u32,Vec<bool>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w114(p:&BTreeMap<u32,Vec<char>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w115(p:&BTreeMap<u32,Vec<f64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w116(p:&BTreeMap<u32,Vec<i32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w117(p:&BTreeMap<u32,Vec<i64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w118(p:&BTreeMap<u32,Vec<u128>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w119(p:&BTreeMap<u32,Vec<u16>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w120(p:&BTreeMap<u32,Vec<u32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w121(p:&BTreeMap<u32,Vec<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w122(p:&BTreeMap<u32,Vec<u8>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w123(p:&BTreeMap<u32,bool>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w124(p:&BTreeMap<u32,char>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w125(p:&BTreeMap<u32,f64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w126(p:&BTreeMap<u32,i32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w127(p:&BTreeMap<u32,i64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w128(p:&BTreeMap<u32,u128>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w129(p:&BTreeMap<u32,u16>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w130(p:&BTreeMap<u32,u32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w131(p:&BTreeMap<u32,u64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w132(p:&BTreeMap<u32,u8>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w133(p:&BTreeMap<u64,Hx>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w134(p:&BTreeMap<u64,Option<String>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w135(p:&BTreeMap<u64,Option<bool>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w136(p:&BTreeMap<u64,Option<char>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w137(p:&BTreeMap<u64,Option<f64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w138(p:&BTreeMap<u64,Option<i32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w139(p:&BTreeMap<u64,Option<i64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w140(p:&BTreeMap<u64,Option<u128>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w141(p:&BTreeMap<u64,Option<u16>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w142(p:&BTreeMap<u64,Option<u32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w143(p:&BTreeMap<u64,Option<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w144(p:&BTreeMap<u64,Option<u8>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w145(p:&BTreeMap<u64,String>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w146(p:&BTreeMap<u64,Vec<String>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w147(p:&BTreeMap<u64,Vec<bool>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w148(p:&BTreeMap<u64,Vec<char>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w149(p:&BTreeMap<u64,Vec<f64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w150(p:&BTreeMap<u64,Vec<i32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w151(p:&BTreeMap<u64,Vec<i64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w152(p:&BTreeMap<u64,Vec<u128>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w153(p:&BTreeMap<u64,Vec<u16>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w154(p:&BTreeMap<u64,Vec<u32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w155(p:&BTreeMap<u64,Vec<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w156(p:&BTreeMap<u64,Vec<u8>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w157(p:&BTreeMap<u64,bool>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w158(p:&BTreeMap<u64,char>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w159(p:&BTreeMap<u64,f64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w160(p:&BTreeMap<u64,i32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w161(p:&BTreeMap<u64,i64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w162(p:&BTreeMap<u64,u128>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w163(p:&BTreeMap<u64,u16>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w164(p:&BTreeMap<u64,u32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w165(p:&BTreeMap<u64,u64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w166(p:&BTreeMap<u64,u8>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w167(p:&BTreeMap<u8,Option<String>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w168(p:&BTreeMap<u8,Option<bool>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w169(p:&BTreeMap<u8,Option<char>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w170(p:&BTreeMap<u8,Option<f64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w171(p:&BTreeMap<u8,Option<i32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w172(p:&BTreeMap<u8,Option<i64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w173(p:&BTreeMap<u8,Option<u128>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w174(p:&BTreeMap<u8,Option<u16>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w175(p:&BTreeMap<u8,Option<u32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w176(p:&BTreeMap<u8,Option<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w177(p:&BTreeMap<u8,Option<u8>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w178(p:&BTreeMap<u8,String>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w179(p:&BTreeMap<u8,Vec<String>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w180(p:&BTreeMap<u8,Vec<bool>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w181(p:&BTreeMap<u8,Vec<char>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w182(p:&BTreeMap<u8,Vec<f64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w183(p:&BTreeMap<u8,Vec<i32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w184(p:&BTreeMap<u8,Vec<i64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w185(p:&BTreeMap<u8,Vec<u128>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w186(p:&BTreeMap<u8,Vec<u16>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w187(p:&BTreeMap<u8,Vec<u32>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w188(p:&BTreeMap<u8,Vec<u64>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w189(p:&BTreeMap<u8,Vec<u8>>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w190(p:&BTreeMap<u8,bool>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w191(p:&BTreeMap<u8,char>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w192(p:&BTreeMap<u8,f64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w193(p:&BTreeMap<u8,i32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w194(p:&BTreeMap<u8,i64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w195(p:&BTreeMap<u8,u128>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w196(p:&BTreeMap<u8,u16>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w197(p:&BTreeMap<u8,u32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w198(p:&BTreeMap<u8,u64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w199(p:&BTreeMap<u8,u8>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w200(p:&BTreeSet<(u64,u64)>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w201(p:&BTreeSet<String>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w202(p:&BTreeSet<UA>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w203(p:&BTreeSet<UB>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w204(p:&BTreeSet<UC>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w205(p:&BTreeSet<UD>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w206(p:&BTreeSet<UE>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w207(p:&BTreeSet<UF>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w208(p:&BTreeSet<i64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w209(p:&BTreeSet<u16>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w210(p:&BTreeSet<u32>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w211(p:&BTreeSet<u64>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w212(p:&BTreeSet<u8>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w213(p:&BTreeSet<usize>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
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
black_box(m0::go18 as fn(&_)->_);
black_box(m0::gc18 as fn(&_)->_);
black_box(m0::go19 as fn(&_)->_);
black_box(m0::gc19 as fn(&_)->_);
black_box(m0::go20 as fn(&_)->_);
black_box(m0::gc20 as fn(&_)->_);
black_box(m0::go21 as fn(&_)->_);
black_box(m0::gc21 as fn(&_)->_);
black_box(m0::go22 as fn(&_)->_);
black_box(m0::gc22 as fn(&_)->_);
black_box(m0::go23 as fn(&_)->_);
black_box(m0::gc23 as fn(&_)->_);
black_box(m0::go24 as fn(&_)->_);
black_box(m0::gc24 as fn(&_)->_);
black_box(m0::go25 as fn(&_)->_);
black_box(m0::gc25 as fn(&_)->_);
black_box(m0::go26 as fn(&_)->_);
black_box(m0::gc26 as fn(&_)->_);
black_box(m0::go27 as fn(&_)->_);
black_box(m0::gc27 as fn(&_)->_);
black_box(m0::go28 as fn(&_)->_);
black_box(m0::gc28 as fn(&_)->_);
black_box(m0::go29 as fn(&_)->_);
black_box(m0::gc29 as fn(&_)->_);
black_box(m0::go30 as fn(&_)->_);
black_box(m0::gc30 as fn(&_)->_);
black_box(m0::go31 as fn(&_)->_);
black_box(m0::gc31 as fn(&_)->_);
black_box(m0::go32 as fn(&_)->_);
black_box(m0::gc32 as fn(&_)->_);
black_box(m0::go33 as fn(&_)->_);
black_box(m0::gc33 as fn(&_)->_);
black_box(m0::go34 as fn(&_)->_);
black_box(m0::gc34 as fn(&_)->_);
black_box(m0::go35 as fn(&_)->_);
black_box(m0::gc35 as fn(&_)->_);
black_box(m0::go36 as fn(&_)->_);
black_box(m0::gc36 as fn(&_)->_);
black_box(m0::go37 as fn(&_)->_);
black_box(m0::gc37 as fn(&_)->_);
black_box(m0::go38 as fn(&_)->_);
black_box(m0::gc38 as fn(&_)->_);
black_box(m0::go39 as fn(&_)->_);
black_box(m0::gc39 as fn(&_)->_);
black_box(m0::go40 as fn(&_)->_);
black_box(m0::gc40 as fn(&_)->_);
black_box(m0::go41 as fn(&_)->_);
black_box(m0::gc41 as fn(&_)->_);
black_box(m0::go42 as fn(&_)->_);
black_box(m0::gc42 as fn(&_)->_);
black_box(m0::go43 as fn(&_)->_);
black_box(m0::gc43 as fn(&_)->_);
black_box(m0::go44 as fn(&_)->_);
black_box(m0::gc44 as fn(&_)->_);
black_box(m0::go45 as fn(&_)->_);
black_box(m0::gc45 as fn(&_)->_);
black_box(m0::go46 as fn(&_)->_);
black_box(m0::gc46 as fn(&_)->_);
black_box(m0::go47 as fn(&_)->_);
black_box(m0::gc47 as fn(&_)->_);
black_box(m0::go48 as fn(&_)->_);
black_box(m0::gc48 as fn(&_)->_);
black_box(m0::go49 as fn(&_)->_);
black_box(m0::gc49 as fn(&_)->_);
black_box(m0::go50 as fn(&_)->_);
black_box(m0::gc50 as fn(&_)->_);
black_box(m0::go51 as fn(&_)->_);
black_box(m0::gc51 as fn(&_)->_);
black_box(m0::go52 as fn(&_)->_);
black_box(m0::gc52 as fn(&_)->_);
black_box(m0::go53 as fn(&_)->_);
black_box(m0::gc53 as fn(&_)->_);
black_box(m0::go54 as fn(&_)->_);
black_box(m0::gc54 as fn(&_)->_);
black_box(m0::go55 as fn(&_)->_);
black_box(m0::gc55 as fn(&_)->_);
black_box(m0::go56 as fn(&_)->_);
black_box(m0::gc56 as fn(&_)->_);
black_box(m0::go57 as fn(&_)->_);
black_box(m0::gc57 as fn(&_)->_);
black_box(m0::go58 as fn(&_)->_);
black_box(m0::gc58 as fn(&_)->_);
black_box(m0::go59 as fn(&_)->_);
black_box(m0::gc59 as fn(&_)->_);
black_box(m0::go60 as fn(&_)->_);
black_box(m0::gc60 as fn(&_)->_);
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
black_box(walk::w10 as fn(&_));
black_box(walk::w11 as fn(&_));
black_box(walk::w12 as fn(&_));
black_box(walk::w13 as fn(&_));
black_box(walk::w14 as fn(&_));
black_box(walk::w15 as fn(&_));
black_box(walk::w16 as fn(&_));
black_box(walk::w17 as fn(&_));
black_box(walk::w18 as fn(&_));
black_box(walk::w19 as fn(&_));
black_box(walk::w20 as fn(&_));
black_box(walk::w21 as fn(&_));
black_box(walk::w22 as fn(&_));
black_box(walk::w23 as fn(&_));
black_box(walk::w24 as fn(&_));
black_box(walk::w25 as fn(&_));
black_box(walk::w26 as fn(&_));
black_box(walk::w27 as fn(&_));
black_box(walk::w28 as fn(&_));
black_box(walk::w29 as fn(&_));
black_box(walk::w30 as fn(&_));
black_box(walk::w31 as fn(&_));
black_box(walk::w32 as fn(&_));
black_box(walk::w33 as fn(&_));
black_box(walk::w34 as fn(&_));
black_box(walk::w35 as fn(&_));
black_box(walk::w36 as fn(&_));
black_box(walk::w37 as fn(&_));
black_box(walk::w38 as fn(&_));
black_box(walk::w39 as fn(&_));
black_box(walk::w40 as fn(&_));
black_box(walk::w41 as fn(&_));
black_box(walk::w42 as fn(&_));
black_box(walk::w43 as fn(&_));
black_box(walk::w44 as fn(&_));
black_box(walk::w45 as fn(&_));
black_box(walk::w46 as fn(&_));
black_box(walk::w47 as fn(&_));
black_box(walk::w48 as fn(&_));
black_box(walk::w49 as fn(&_));
black_box(walk::w50 as fn(&_));
black_box(walk::w51 as fn(&_));
black_box(walk::w52 as fn(&_));
black_box(walk::w53 as fn(&_));
black_box(walk::w54 as fn(&_));
black_box(walk::w55 as fn(&_));
black_box(walk::w56 as fn(&_));
black_box(walk::w57 as fn(&_));
black_box(walk::w58 as fn(&_));
black_box(walk::w59 as fn(&_));
black_box(walk::w60 as fn(&_));
black_box(walk::w61 as fn(&_));
black_box(walk::w62 as fn(&_));
black_box(walk::w63 as fn(&_));
black_box(walk::w64 as fn(&_));
black_box(walk::w65 as fn(&_));
black_box(walk::w66 as fn(&_));
black_box(walk::w67 as fn(&_));
black_box(walk::w68 as fn(&_));
black_box(walk::w69 as fn(&_));
black_box(walk::w70 as fn(&_));
black_box(walk::w71 as fn(&_));
black_box(walk::w72 as fn(&_));
black_box(walk::w73 as fn(&_));
black_box(walk::w74 as fn(&_));
black_box(walk::w75 as fn(&_));
black_box(walk::w76 as fn(&_));
black_box(walk::w77 as fn(&_));
black_box(walk::w78 as fn(&_));
black_box(walk::w79 as fn(&_));
black_box(walk::w80 as fn(&_));
black_box(walk::w81 as fn(&_));
black_box(walk::w82 as fn(&_));
black_box(walk::w83 as fn(&_));
black_box(walk::w84 as fn(&_));
black_box(walk::w85 as fn(&_));
black_box(walk::w86 as fn(&_));
black_box(walk::w87 as fn(&_));
black_box(walk::w88 as fn(&_));
black_box(walk::w89 as fn(&_));
black_box(walk::w90 as fn(&_));
black_box(walk::w91 as fn(&_));
black_box(walk::w92 as fn(&_));
black_box(walk::w93 as fn(&_));
black_box(walk::w94 as fn(&_));
black_box(walk::w95 as fn(&_));
black_box(walk::w96 as fn(&_));
black_box(walk::w97 as fn(&_));
black_box(walk::w98 as fn(&_));
black_box(walk::w99 as fn(&_));
black_box(walk::w100 as fn(&_));
black_box(walk::w101 as fn(&_));
black_box(walk::w102 as fn(&_));
black_box(walk::w103 as fn(&_));
black_box(walk::w104 as fn(&_));
black_box(walk::w105 as fn(&_));
black_box(walk::w106 as fn(&_));
black_box(walk::w107 as fn(&_));
black_box(walk::w108 as fn(&_));
black_box(walk::w109 as fn(&_));
black_box(walk::w110 as fn(&_));
black_box(walk::w111 as fn(&_));
black_box(walk::w112 as fn(&_));
black_box(walk::w113 as fn(&_));
black_box(walk::w114 as fn(&_));
black_box(walk::w115 as fn(&_));
black_box(walk::w116 as fn(&_));
black_box(walk::w117 as fn(&_));
black_box(walk::w118 as fn(&_));
black_box(walk::w119 as fn(&_));
black_box(walk::w120 as fn(&_));
black_box(walk::w121 as fn(&_));
black_box(walk::w122 as fn(&_));
black_box(walk::w123 as fn(&_));
black_box(walk::w124 as fn(&_));
black_box(walk::w125 as fn(&_));
black_box(walk::w126 as fn(&_));
black_box(walk::w127 as fn(&_));
black_box(walk::w128 as fn(&_));
black_box(walk::w129 as fn(&_));
black_box(walk::w130 as fn(&_));
black_box(walk::w131 as fn(&_));
black_box(walk::w132 as fn(&_));
black_box(walk::w133 as fn(&_));
black_box(walk::w134 as fn(&_));
black_box(walk::w135 as fn(&_));
black_box(walk::w136 as fn(&_));
black_box(walk::w137 as fn(&_));
black_box(walk::w138 as fn(&_));
black_box(walk::w139 as fn(&_));
black_box(walk::w140 as fn(&_));
black_box(walk::w141 as fn(&_));
black_box(walk::w142 as fn(&_));
black_box(walk::w143 as fn(&_));
black_box(walk::w144 as fn(&_));
black_box(walk::w145 as fn(&_));
black_box(walk::w146 as fn(&_));
black_box(walk::w147 as fn(&_));
black_box(walk::w148 as fn(&_));
black_box(walk::w149 as fn(&_));
black_box(walk::w150 as fn(&_));
black_box(walk::w151 as fn(&_));
black_box(walk::w152 as fn(&_));
black_box(walk::w153 as fn(&_));
black_box(walk::w154 as fn(&_));
black_box(walk::w155 as fn(&_));
black_box(walk::w156 as fn(&_));
black_box(walk::w157 as fn(&_));
black_box(walk::w158 as fn(&_));
black_box(walk::w159 as fn(&_));
black_box(walk::w160 as fn(&_));
black_box(walk::w161 as fn(&_));
black_box(walk::w162 as fn(&_));
black_box(walk::w163 as fn(&_));
black_box(walk::w164 as fn(&_));
black_box(walk::w165 as fn(&_));
black_box(walk::w166 as fn(&_));
black_box(walk::w167 as fn(&_));
black_box(walk::w168 as fn(&_));
black_box(walk::w169 as fn(&_));
black_box(walk::w170 as fn(&_));
black_box(walk::w171 as fn(&_));
black_box(walk::w172 as fn(&_));
black_box(walk::w173 as fn(&_));
black_box(walk::w174 as fn(&_));
black_box(walk::w175 as fn(&_));
black_box(walk::w176 as fn(&_));
black_box(walk::w177 as fn(&_));
black_box(walk::w178 as fn(&_));
black_box(walk::w179 as fn(&_));
black_box(walk::w180 as fn(&_));
black_box(walk::w181 as fn(&_));
black_box(walk::w182 as fn(&_));
black_box(walk::w183 as fn(&_));
black_box(walk::w184 as fn(&_));
black_box(walk::w185 as fn(&_));
black_box(walk::w186 as fn(&_));
black_box(walk::w187 as fn(&_));
black_box(walk::w188 as fn(&_));
black_box(walk::w189 as fn(&_));
black_box(walk::w190 as fn(&_));
black_box(walk::w191 as fn(&_));
black_box(walk::w192 as fn(&_));
black_box(walk::w193 as fn(&_));
black_box(walk::w194 as fn(&_));
black_box(walk::w195 as fn(&_));
black_box(walk::w196 as fn(&_));
black_box(walk::w197 as fn(&_));
black_box(walk::w198 as fn(&_));
black_box(walk::w199 as fn(&_));
black_box(walk::w200 as fn(&_));
black_box(walk::w201 as fn(&_));
black_box(walk::w202 as fn(&_));
black_box(walk::w203 as fn(&_));
black_box(walk::w204 as fn(&_));
black_box(walk::w205 as fn(&_));
black_box(walk::w206 as fn(&_));
black_box(walk::w207 as fn(&_));
black_box(walk::w208 as fn(&_));
black_box(walk::w209 as fn(&_));
black_box(walk::w210 as fn(&_));
black_box(walk::w211 as fn(&_));
black_box(walk::w212 as fn(&_));
black_box(walk::w213 as fn(&_));}
