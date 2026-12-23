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
pub struct F1(pub [u64;1]); impl Serialize for F1 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(1)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F2(pub [u64;2]); impl Serialize for F2 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(2)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F3(pub [u64;3]); impl Serialize for F3 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(3)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F4(pub [u64;4]); impl Serialize for F4 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(4)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F5(pub [u64;5]); impl Serialize for F5 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(5)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F6(pub [u64;6]); impl Serialize for F6 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(6)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F7(pub [u64;7]); impl Serialize for F7 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(7)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F8(pub [u64;8]); impl Serialize for F8 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(8)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F9(pub [u64;9]); impl Serialize for F9 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(9)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F10(pub [u64;10]); impl Serialize for F10 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(10)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F11(pub [u64;11]); impl Serialize for F11 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(11)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F12(pub [u64;12]); impl Serialize for F12 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(12)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F13(pub [u64;13]); impl Serialize for F13 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(13)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F14(pub [u64;14]); impl Serialize for F14 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(14)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F15(pub [u64;15]); impl Serialize for F15 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(15)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F16(pub [u64;16]); impl Serialize for F16 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(16)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F17(pub [u64;17]); impl Serialize for F17 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(17)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F18(pub [u64;18]); impl Serialize for F18 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(18)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F19(pub [u64;19]); impl Serialize for F19 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(19)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F20(pub [u64;20]); impl Serialize for F20 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(20)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F21(pub [u64;21]); impl Serialize for F21 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(21)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F22(pub [u64;22]); impl Serialize for F22 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(22)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F23(pub [u64;23]); impl Serialize for F23 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(23)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F24(pub [u64;24]); impl Serialize for F24 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(24)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F25(pub [u64;25]); impl Serialize for F25 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(25)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F26(pub [u64;26]); impl Serialize for F26 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(26)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F27(pub [u64;27]); impl Serialize for F27 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(27)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F28(pub [u64;28]); impl Serialize for F28 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(28)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F29(pub [u64;29]); impl Serialize for F29 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(29)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F30(pub [u64;30]); impl Serialize for F30 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(30)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F31(pub [u64;31]); impl Serialize for F31 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(31)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F32(pub [u64;32]); impl Serialize for F32 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(32)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F33(pub [u64;33]); impl Serialize for F33 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(33)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F34(pub [u64;34]); impl Serialize for F34 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(34)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F35(pub [u64;35]); impl Serialize for F35 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(35)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F36(pub [u64;36]); impl Serialize for F36 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(36)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F37(pub [u64;37]); impl Serialize for F37 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(37)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F38(pub [u64;38]); impl Serialize for F38 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(38)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F39(pub [u64;39]); impl Serialize for F39 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(39)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F40(pub [u64;40]); impl Serialize for F40 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(40)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F41(pub [u64;41]); impl Serialize for F41 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(41)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F42(pub [u64;42]); impl Serialize for F42 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(42)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F43(pub [u64;43]); impl Serialize for F43 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(43)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F44(pub [u64;44]); impl Serialize for F44 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(44)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F45(pub [u64;45]); impl Serialize for F45 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(45)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F46(pub [u64;46]); impl Serialize for F46 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(46)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F47(pub [u64;47]); impl Serialize for F47 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(47)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F48(pub [u64;48]); impl Serialize for F48 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(48)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F49(pub [u64;49]); impl Serialize for F49 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(49)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F50(pub [u64;50]); impl Serialize for F50 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(50)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F51(pub [u64;51]); impl Serialize for F51 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(51)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F52(pub [u64;52]); impl Serialize for F52 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(52)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F53(pub [u64;53]); impl Serialize for F53 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(53)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F54(pub [u64;54]); impl Serialize for F54 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(54)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F55(pub [u64;55]); impl Serialize for F55 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(55)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F56(pub [u64;56]); impl Serialize for F56 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(56)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F57(pub [u64;57]); impl Serialize for F57 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(57)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F58(pub [u64;58]); impl Serialize for F58 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(58)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F59(pub [u64;59]); impl Serialize for F59 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(59)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F60(pub [u64;60]); impl Serialize for F60 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(60)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F61(pub [u64;61]); impl Serialize for F61 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(61)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F62(pub [u64;62]); impl Serialize for F62 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(62)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F63(pub [u64;63]); impl Serialize for F63 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(63)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F64(pub [u64;64]); impl Serialize for F64 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(64)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F65(pub [u64;65]); impl Serialize for F65 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(65)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F66(pub [u64;66]); impl Serialize for F66 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(66)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F67(pub [u64;67]); impl Serialize for F67 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(67)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F68(pub [u64;68]); impl Serialize for F68 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(68)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F69(pub [u64;69]); impl Serialize for F69 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(69)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F70(pub [u64;70]); impl Serialize for F70 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(70)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F71(pub [u64;71]); impl Serialize for F71 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(71)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F72(pub [u64;72]); impl Serialize for F72 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(72)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F73(pub [u64;73]); impl Serialize for F73 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(73)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F74(pub [u64;74]); impl Serialize for F74 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(74)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F75(pub [u64;75]); impl Serialize for F75 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(75)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F76(pub [u64;76]); impl Serialize for F76 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(76)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F77(pub [u64;77]); impl Serialize for F77 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(77)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F78(pub [u64;78]); impl Serialize for F78 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(78)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F79(pub [u64;79]); impl Serialize for F79 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(79)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F80(pub [u64;80]); impl Serialize for F80 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(80)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F81(pub [u64;81]); impl Serialize for F81 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(81)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F82(pub [u64;82]); impl Serialize for F82 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(82)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F83(pub [u64;83]); impl Serialize for F83 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(83)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F84(pub [u64;84]); impl Serialize for F84 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(84)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F85(pub [u64;85]); impl Serialize for F85 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(85)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F86(pub [u64;86]); impl Serialize for F86 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(86)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F87(pub [u64;87]); impl Serialize for F87 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(87)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F88(pub [u64;88]); impl Serialize for F88 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(88)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F89(pub [u64;89]); impl Serialize for F89 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(89)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F90(pub [u64;90]); impl Serialize for F90 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(90)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F91(pub [u64;91]); impl Serialize for F91 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(91)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F92(pub [u64;92]); impl Serialize for F92 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(92)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F93(pub [u64;93]); impl Serialize for F93 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(93)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F94(pub [u64;94]); impl Serialize for F94 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(94)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F95(pub [u64;95]); impl Serialize for F95 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(95)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F96(pub [u64;96]); impl Serialize for F96 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(96)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F97(pub [u64;97]); impl Serialize for F97 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(97)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F98(pub [u64;98]); impl Serialize for F98 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(98)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F99(pub [u64;99]); impl Serialize for F99 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(99)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }
pub struct F100(pub [u64;100]); impl Serialize for F100 { fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { let mut t=s.serialize_tuple(100)?; for x in self.0.iter() { t.serialize_element(x)?; } t.end() } }

pub mod m0 { use super::*;
#[derive(Serialize)] pub struct S0 {pub field_0:Hx,pub field_1:Vec<Hx>,pub field_2:Option<Hx>,pub field_3:Vec<(Hx,u64)>,pub field_4:Vec<(Hx,String)>,pub field_5:BTreeMap<u64,Hx>}
#[inline(never)] pub fn go0(p:&S0)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc0(p:&S0)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S1 {pub field_0:BTreeMap<String,Hx>,pub field_1:BTreeSet<(u64,u64)>,pub field_2:Vec<(u64,u64)>,pub field_3:Vec<(String,u64)>,pub field_4:Vec<(u64,String)>,pub field_5:Vec<(u64,Vec<(u64,u64)>)>}
#[inline(never)] pub fn go1(p:&S1)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc1(p:&S1)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S2 {pub field_0:Vec<F1>,pub field_1:Vec<F2>,pub field_2:Vec<F3>,pub field_3:Vec<F4>,pub field_4:Vec<F5>,pub field_5:Vec<F6>}
#[inline(never)] pub fn go2(p:&S2)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc2(p:&S2)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S3 {pub field_0:Vec<F7>,pub field_1:Vec<F8>,pub field_2:Vec<F9>,pub field_3:Vec<F10>,pub field_4:Vec<F11>,pub field_5:Vec<F12>}
#[inline(never)] pub fn go3(p:&S3)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc3(p:&S3)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S4 {pub field_0:Vec<F13>,pub field_1:Vec<F14>,pub field_2:Vec<F15>,pub field_3:Vec<F16>,pub field_4:Vec<F17>,pub field_5:Vec<F18>}
#[inline(never)] pub fn go4(p:&S4)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc4(p:&S4)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S5 {pub field_0:Vec<F19>,pub field_1:Vec<F20>,pub field_2:Vec<F21>,pub field_3:Vec<F22>,pub field_4:Vec<F23>,pub field_5:Vec<F24>}
#[inline(never)] pub fn go5(p:&S5)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc5(p:&S5)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S6 {pub field_0:Vec<F25>,pub field_1:Vec<F26>,pub field_2:Vec<F27>,pub field_3:Vec<F28>,pub field_4:Vec<F29>,pub field_5:Vec<F30>}
#[inline(never)] pub fn go6(p:&S6)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc6(p:&S6)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S7 {pub field_0:Vec<F31>,pub field_1:Vec<F32>,pub field_2:Vec<F33>,pub field_3:Vec<F34>,pub field_4:Vec<F35>,pub field_5:Vec<F36>}
#[inline(never)] pub fn go7(p:&S7)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc7(p:&S7)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S8 {pub field_0:Vec<F37>,pub field_1:Vec<F38>,pub field_2:Vec<F39>,pub field_3:Vec<F40>,pub field_4:Vec<F41>,pub field_5:Vec<F42>}
#[inline(never)] pub fn go8(p:&S8)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc8(p:&S8)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S9 {pub field_0:Vec<F43>,pub field_1:Vec<F44>,pub field_2:Vec<F45>,pub field_3:Vec<F46>,pub field_4:Vec<F47>,pub field_5:Vec<F48>}
#[inline(never)] pub fn go9(p:&S9)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc9(p:&S9)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S10 {pub field_0:Vec<F49>,pub field_1:Vec<F50>,pub field_2:Vec<F51>,pub field_3:Vec<F52>,pub field_4:Vec<F53>,pub field_5:Vec<F54>}
#[inline(never)] pub fn go10(p:&S10)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc10(p:&S10)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S11 {pub field_0:Vec<F55>,pub field_1:Vec<F56>,pub field_2:Vec<F57>,pub field_3:Vec<F58>,pub field_4:Vec<F59>,pub field_5:Vec<F60>}
#[inline(never)] pub fn go11(p:&S11)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc11(p:&S11)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S12 {pub field_0:Vec<F61>,pub field_1:Vec<F62>,pub field_2:Vec<F63>,pub field_3:Vec<F64>,pub field_4:Vec<F65>,pub field_5:Vec<F66>}
#[inline(never)] pub fn go12(p:&S12)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc12(p:&S12)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S13 {pub field_0:Vec<F67>,pub field_1:Vec<F68>,pub field_2:Vec<F69>,pub field_3:Vec<F70>,pub field_4:Vec<F71>,pub field_5:Vec<F72>}
#[inline(never)] pub fn go13(p:&S13)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc13(p:&S13)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S14 {pub field_0:Vec<F73>,pub field_1:Vec<F74>,pub field_2:Vec<F75>,pub field_3:Vec<F76>,pub field_4:Vec<F77>,pub field_5:Vec<F78>}
#[inline(never)] pub fn go14(p:&S14)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc14(p:&S14)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S15 {pub field_0:Vec<F79>,pub field_1:Vec<F80>,pub field_2:Vec<F81>,pub field_3:Vec<F82>,pub field_4:Vec<F83>,pub field_5:Vec<F84>}
#[inline(never)] pub fn go15(p:&S15)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc15(p:&S15)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S16 {pub field_0:Vec<F85>,pub field_1:Vec<F86>,pub field_2:Vec<F87>,pub field_3:Vec<F88>,pub field_4:Vec<F89>,pub field_5:Vec<F90>}
#[inline(never)] pub fn go16(p:&S16)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc16(p:&S16)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S17 {pub field_0:Vec<F91>,pub field_1:Vec<F92>,pub field_2:Vec<F93>,pub field_3:Vec<F94>,pub field_4:Vec<F95>,pub field_5:Vec<F96>}
#[inline(never)] pub fn go17(p:&S17)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc17(p:&S17)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }

#[derive(Serialize)] pub struct S18 {pub field_0:Vec<F97>,pub field_1:Vec<F98>,pub field_2:Vec<F99>,pub field_3:Vec<F100>}
#[inline(never)] pub fn go18(p:&S18)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc18(p:&S18)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }
}
pub mod walk { use super::*;
#[inline(never)] pub fn w0(p:&BTreeMap<String,Hx>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w1(p:&BTreeMap<u64,Hx>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
#[inline(never)] pub fn w2(p:&BTreeSet<(u64,u64)>) { for x in p { black_box(x); } for x in p { black_box(&x); } }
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
black_box(opt2::go as fn(&_)->_);
black_box(hh::go as fn(&_)->_);
black_box(hh::gc as fn(&_)->_);
black_box(hh::rd as fn(&_)->_);
black_box(oc::go as fn(&_)->_);
black_box(oc::gc as fn(&_)->_);
black_box(walk::w0 as fn(&_));
black_box(walk::w1 as fn(&_));
black_box(walk::w2 as fn(&_));}

pub mod opt2 { use super::*;
pub fn cs<T:Serialize,S:Serializer>(x:&BTreeSet<T>,s:S)->Result<S::Ok,S::Error> { s.collect_seq(x) }
#[derive(Serialize)] pub struct O1 {pub a:Option<BTreeSet<Hx>>,#[serde(serialize_with="cs")] pub b:BTreeSet<Hx>,pub c:Option<BTreeSet<u64>>,#[serde(serialize_with="cs")] pub d:BTreeSet<u64>}
#[inline(never)] pub fn go(p:&O1)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
}

pub mod hh { use super::*; use primitive_types::{H160,H256};
#[derive(Serialize)] pub struct K0 {pub a:Option<H256>,pub b:Option<H160>,pub c:H256,pub d:H160,pub e:Vec<H256>,pub f:Vec<H160>,pub g:BTreeSet<H160>,pub h:Option<BTreeSet<H160>>,#[serde(serialize_with="super::opt2::cs")] pub i:BTreeSet<H160>,pub j:BTreeMap<H160,u64>,pub k:Option<Vec<H256>>,pub l:Vec<(H160,u64)>}
#[inline(never)] pub fn go(p:&K0)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc(p:&K0)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }
#[derive(Deserialize)] pub struct K1 {pub a:Option<H256>,pub b:Option<H160>,pub c:H256,pub d:H160,pub e:Vec<H256>}
#[inline(never)] pub fn rd(p:&[u8])->serde_json::Result<K1> { serde_json::from_slice(p) }
}

pub mod oc { use super::*; use primitive_types::{H128,H160,H256};
#[derive(Serialize)] #[serde(untagged)] pub enum E0 { Oid(u64), Cloid(H128) }
#[derive(Serialize)] #[serde(untagged)] pub enum E1 { Cloid(H128), Oid(u64) }
#[derive(Serialize)] pub struct K2 {pub a:E0,pub b:E1,pub c:Option<H128>,pub d:H128,pub e:Vec<E0>,pub f:Vec<H128>}
#[inline(never)] pub fn go(p:&K2)->serde_json::Result<Vec<u8>> { serde_json::to_vec_pretty(p) }
#[inline(never)] pub fn gc(p:&K2)->serde_json::Result<Vec<u8>> { serde_json::to_vec(p) }
}

