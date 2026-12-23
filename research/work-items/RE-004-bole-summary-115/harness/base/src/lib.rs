//! Shared upstream crate of the harness. Map, metadata and amount helpers that the target
//! reaches through GOT calls or carries inline. Names and the crate split are inferred.
use std::collections::{BTreeMap,VecDeque,btree_map,vec_deque};
pub enum L1Map<K,V>{Small(VecDeque<(K,V)>),Large(BTreeMap<K,V>)}
pub struct Iter<'a,K,V>{inner:Inner<'a,K,V>}
enum Inner<'a,K,V>{Small(vec_deque::Iter<'a,(K,V)>),Large(btree_map::Iter<'a,K,V>)}
impl<'a,K,V> Iterator for Iter<'a,K,V>{
    type Item=(&'a K,&'a V);
    fn next(&mut self)->Option<(&'a K,&'a V)>{
        match &mut self.inner{Inner::Small(i)=>i.next().map(|(k,v)|(k,v)),Inner::Large(i)=>i.next()}
    }
}
impl<K:Ord,V> L1Map<K,V>{
    pub fn iter(&self)->Iter<'_,K,V>{let inner=match self{L1Map::Small(d)=>Inner::Small(d.iter()),L1Map::Large(t)=>Inner::Large(t.iter())};Iter{inner}}
    pub fn get(&self,key:&K)->Option<&V>{
        match self{
            L1Map::Small(d)=>{let i=d.binary_search_by(|(k,_)|k.cmp(key)).ok()?;d.get(i).map(|(_,v)|v)}
            L1Map::Large(t)=>t.get(key),
        }
    }
}
#[inline(never)] #[cold] #[track_caller]
pub fn overflow_event(code:u8){ let l=std::panic::Location::caller(); eprintln!("{code} {l}"); }
mod scale;
#[repr(C)]
pub struct Token{prefix:[u8;0x48],size:u8,wei:u8,rest:[u8;0x10e]}
#[repr(C)]
pub struct Meta{pairs:Vec<[usize;4]>,tokens:Vec<Token>}
impl Meta{
    /// Token rows as (size, wei) decimals. Only the tests call this.
    pub fn new(rows:&[(u8,u8)])->Meta{Meta{pairs:vec![],tokens:rows.iter().map(|&(size,wei)|Token{prefix:[0;0x48],size,wei,rest:[0;0x10e]}).collect()}}
    fn decimals(&self,i:usize)->(u8,u8){let r=self.tokens.get(i).unwrap();(r.size,r.wei)}}
#[inline(never)]
pub fn convert(amount:u64,token:u64,price:u64,up:bool,meta:&Meta)->Option<u64>{scale::value(amount,token as usize,price,up,|t|meta.decimals(t))}
#[derive(Clone,Copy,Debug,Default,PartialEq,PartialOrd,Eq,Ord)]
pub struct Usd(pub u64);
impl std::ops::AddAssign for Usd{
    #[inline]
    fn add_assign(&mut self,o:Usd){ self.0=add(self.0,o.0) }
}
#[inline]
pub fn add(a:u64,b:u64)->u64{ a.checked_add(b).unwrap_or_else(||{overflow_event(0);a.saturating_add(b)}) }
#[inline]
pub fn value(amount:u64,token:u64,price:u64,up:bool,meta:&Meta)->Option<Usd>{convert(amount,token,price,up,meta).map(Usd)}
