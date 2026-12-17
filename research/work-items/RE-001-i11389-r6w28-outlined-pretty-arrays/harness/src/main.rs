// MIT: independently authored generic-instantiation driver, never run.
use serde::{Serialize,Serializer};
use serde::ser::{SerializeSeq,SerializeTuple};
use std::hint::black_box;
#[derive(Default)] struct Out(u64);
impl Serialize for Out {
    #[inline(never)]
    fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error> { black_box(s.serialize_u64(black_box(self.0))) }
}
struct Pair<'a,K,V>(&'a K,&'a V);
#[inline(never)]
fn second<S:SerializeTuple,V:Serialize>(s:&mut S,v:&V)->Result<(),S::Error>{s.serialize_element(v)}
impl<K:Serialize,V:Serialize> Serialize for Pair<'_,K,V>{
fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error>{
let mut seq=s.serialize_tuple(2)?;
seq.serialize_element(self.0)?;
second(&mut seq,self.1)?;
seq.end()
}}
struct Pairs<K,V>(Vec<(K,V)>);
#[inline(never)]
fn element<S:SerializeSeq,T:Serialize>(s:&mut S,t:&T)->Result<(),S::Error> {s.serialize_element(t)}
impl<K:Serialize,V:Serialize> Serialize for Pairs<K,V> {
 fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error>{
 let mut seq=s.serialize_seq(Some(self.0.len()))?;
 for (k,v) in &self.0 {element(&mut seq,&Pair(k,v))?;}
 seq.end()
 }
}
#[inline(never)]
fn emit<K:Serialize,V:Serialize>(v:&Pairs<K,V>)->Vec<u8> {serde_json::to_vec_pretty(black_box(v)).unwrap()}
struct Map<K,V>(std::collections::BTreeMap<K,V>);
impl<K:Serialize,V:Serialize> Serialize for Map<K,V>{
fn serialize<S:Serializer>(&self,s:S)->Result<S::Ok,S::Error>{s.collect_seq(self.0.iter())}
}
#[inline(never)] fn map_emit<K:Serialize,V:Serialize>(v:&Map<K,V>)->Vec<u8>{serde_json::to_vec_pretty(black_box(v)).unwrap()}
fn main(){
black_box(map_emit(&Map(std::collections::BTreeMap::from([(0u64,Out(1))]))));
black_box(map_emit(&Map(std::collections::BTreeMap::from([(String::new(),Out(1))]))));

macro_rules! p {($k:expr,$v:expr)=>{black_box(emit(&Pairs(vec![($k,$v)])));}}
p!(0u64,Out(1));p!(0u32,Out(1));p!(String::new(),Out(1));
p!(0u8,Out(1));p!(0u16,Out(1));p!(0i64,Out(1));p!(false,Out(1));
p!(Out(1),Out(2));p!(String::new(),String::new());
}
