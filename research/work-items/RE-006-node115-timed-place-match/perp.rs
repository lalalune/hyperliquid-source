//! Timed perp order placement of node #115. Copy of `timed.rs` in RE-006-node115-orderbook-p03-timed-perp-place-55f7e00-v3
//! with the changes marked CHANGED (see README). Names, types and callees are placeholders. Nothing built is run.
// ExL fields sit 0xb70 bytes (366 words) after the ExM ones; every field after `meta` moves by that amount.
#[cfg(exl)] const NPAD:usize=366;
#[cfg(not(exl))] const NPAD:usize=0;
use std::hint::black_box; use std::collections::{BTreeMap,VecDeque}; use std::time::Instant; use std::num::NonZeroU64;
#[derive(Clone,Copy,PartialEq,Eq)] pub struct Address([u8;20]);
#[repr(u16)] pub enum Error{ Zero=0, NoPair(u64)=0x66, Boxed(Box<dyn Fn()>)=0x3d, Owned(String,String,Vec<u128>)=0xf0, NoDex=0x156, Text(String)=0x160, Last([u16;3],[u128;6])=0x1a1 }
impl std::fmt::Debug for Error{ fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{ f.write_str("e") } }
pub struct Done{ rows:Vec<[u64;20]>, x:[u64;3], s:String }
type Res=Result<Done,Error>;
pub enum L1Map<K,V>{ Small(VecDeque<(K,V)>), Large(BTreeMap<K,V>) }
impl<K:Ord,V> L1Map<K,V>{
  pub fn get(&self,key:&K)->Option<&V>{ match self{ Self::Small(r)=>r.binary_search_by(|(k,_)|k.cmp(key)).ok().and_then(|i|r.get(i).map(|(_,v)|v)), Self::Large(t)=>t.get(key) } }
  pub fn contains(&self,key:&K)->bool{ match self{ Self::Small(r)=>r.binary_search_by(|(k,_)|k.cmp(key)).is_ok(), Self::Large(t)=>t.contains_key(key) } } }
#[derive(Clone,Copy)] #[repr(C)] pub struct Order{ size:Option<u64>, a:[u64;2], px:u64, asset:u64, side:bool, b:[u64;2] }
#[repr(C)] pub struct Extra{ rows:Option<Vec<[u64;4]>>, r:[u64;4] }
pub enum Origin{ Trade{t:u64,rows:Vec<[u64;9]>,extra:Extra,u:NonZeroU64}, Other(u64), More(u64) }

#[repr(C)] pub struct Spot{ base:u64, quote:u64, x:[u64;2] }
#[repr(C)] pub struct Meta{ spots:Vec<Spot>, tokens:Vec<[u64;3]> }
#[repr(C)] pub struct Book{ a:[u64;21], levels:Levels, b:[u64;3] }
pub struct Levels{ w:[u64;12] }
pub trait Listener{ fn l0(&self); fn l1(&self); fn accepted(&self,ntl:f64,user:Address,side:bool,slip:Option<f64>,now:Instant); fn refused(&self,user:Address,e:&Error,now:Instant); }
#[repr(C)] pub struct Exchange<const N:usize>{ h:[u64;18], meta:Meta, pad:[u64;N], p0:[u64;HP0], perps:Vec<[u64;5]>, p1:[u64;HP1], tried:u64, placed:u64, p2:[u64;HP2], books:Vec<Book>, p3:[u64;HP3], map:L1Map<u64,[u64;4]>, p4:[u64;HP4], listener:Option<Box<dyn Listener>> }
const HP0:usize=(0x7c0-0xc0)/8; const HP1:usize=(0xb60-0x7d8)/8; const HP2:usize=(0x3ad8-0xb70)/8; const HP3:usize=(0x3fc8-0x3af0)/8; const HP4:usize=(0x4278-0x3fc8-0x20)/8;
pub trait Market<const N:usize>{ fn place(ex:&mut Exchange<N>,order:&Order,user:&Address,origin:Origin)->Res; fn mid(ex:&Exchange<N>,asset:u64)->Option<NonZeroU64>; const UNIT:f64; fn ntl(size:Option<u64>,px:u64)->Option<u64>; fn ntlp(size:Option<u64>,px:u64)->(u64,bool); }
pub struct SpotMarket; #[repr(u64)] pub enum Kind{ A(u64,u64)=0, B(u64,u64)=1, C=2 }
#[repr(C)] pub struct AK{ asset:u64, kind:u64 }
#[repr(C)] pub struct Req<'a>{ order:Order, src:Origin, ak:&'a u64, user:&'a Address }
#[repr(C)] pub struct Placed{ h:[u64;2], r:Res }
impl<const N:usize> Exchange<N>{
  fn listed(&self,s:u64)->bool{ self.map.contains(&s) } fn tradable(&self,s:u64)->Result<(),Error>{ if !self.listed(s) && self.meta.spots[s as usize].quote==0 { return Err(Error::NoPair(s)) } Ok(()) }
  #[inline(never)] fn place_spot(order:Order,user:Address,origin:Origin,ex:&mut Self)->Res{ black_box((&order,&user,&origin,&*ex)); ex.tried+=1; if black_box(ex.tried)==3 {Err(Error::NoDex)} else {panic!()} }
}
impl<const N:usize> Exchange<N>{
  // CHANGED: takes the request by pointer.
  #[inline(never)] fn place_perp(ex:&mut Self,user:Address,f:bool,di:usize,k:&Kind,req:*mut Req,_x:u64)->Placed{ black_box((&*ex,&user,f,di,k,&req)); drop(unsafe{req.read()}); ex.tried+=1; if black_box(ex.tried)==3 {Placed{h:[1,0],r:Err(Error::NoDex)}} else {panic!()} }
  #[inline(never)] fn perp_book(asset:u64,ex:&Self)->&Book{ black_box(asset); &ex.books[black_box(0)] }
}
impl Levels{ #[inline(never)] fn best(&self)->[Option<NonZeroU64>;2]{ let w=black_box(&self.w); assert!(w[3]!=8); [NonZeroU64::new(w[0]),NonZeroU64::new(w[1])] } }
impl<const N:usize> Market<N> for SpotMarket{
  fn place(ex:&mut Exchange<N>,order:&Order,user:&Address,origin:Origin)->Res{ if let Err(e)=ex.tradable(order.asset) { return refuse(origin,e) } Exchange::place_spot(*order,*user,origin,ex) }
  fn mid(ex:&Exchange<N>,asset:u64)->Option<NonZeroU64>{ let [a,b]=ex.books[asset as usize].levels.best(); Some(a?.midpoint(b?)) }
  const UNIT:f64=1e8; fn ntl(size:Option<u64>,px:u64)->Option<u64>{ px.checked_mul(size.unwrap_or(0)) } fn ntlp(size:Option<u64>,px:u64)->(u64,bool){ match size { Some(s)=>s.overflowing_mul(px), None=>(0,false) } }
}
pub struct Args<'a>{ order:Order, rows:Vec<[u64;9]>, extra:Extra, t:&'a u64, u:&'a u64, user:&'a Address }
extern "C-unwind" { fn metrics_sampled(n:u32)->bool; }
#[inline(always)] fn sampled(n:u32)->bool{ unsafe{ metrics_sampled(n) } }
const MAX:u64=(1<<63)-2;
#[inline(never)] pub fn vv_<const N:usize,R>(ex:&mut Exchange<N>,f:impl FnOnce(&mut Exchange<N>)->R)->R{ let start=sampled(50).then(Instant::now); let r=f(ex); if let Some(s)=start { Instant::now().duration_since(s); } r }
pub fn trade<const N:usize>(ex:&mut Exchange<N>,order:Order,rows:Vec<[u64;9]>,extra:Extra,t:&u64,u:&u64,user:&Address)->Res{
  vv_(ex,move|ex|{
    let now=Instant::now();
    ex.tried=ex.tried.saturating_add(1);
    // CHANGED: `u` (offset 0x50) is written after `t`; a build device for the store order.
    let mut origin=Origin::Trade{t:*t,rows,extra,u:NonZeroU64::MIN}; unsafe{ (&raw mut origin).cast::<u64>().add(10).write(*u) };
    let di=order.asset as usize/10_000;
    ex.perps.get(di).ok_or(Error::NoDex).unwrap();
    let r=pplace(ex,&order,user,origin,di);
    match &r { Ok(_)=>{ ex.placed=ex.placed.saturating_add(1); if ex.listener.is_some() { let ntl=mul3(order.px,order.size.unwrap_or(0)).unwrap(); let n=ntl as i64 as f64/<SpotMarket as Market<N>>::UNIT; let mid=pmid(ex,order.asset); if let Some(l)=&ex.listener { let slip=mid.map(|m|m.get() as f64/order.px as f64-1.0);l.accepted(n,*user,order.side,slip,now); } } } Err(e)=>if let Some(l)=&ex.listener { l.refused(*user,e,now) } }
    r
  })
}
fn pmid<const N:usize>(ex:&Exchange<N>,asset:u64)->Option<NonZeroU64>{ let [a,b]=Exchange::perp_book(asset,ex).levels.best(); Some(a?.midpoint(b?)) }
#[inline(always)] fn pplace<const N:usize>(ex:&mut Exchange<N>,order:&Order,user:&Address,origin:Origin,di:usize)->Res{
  let us=*user; let a=order.asset; let k=Kind::C;
  // CHANGED: request filled in place (`ak` before `order`), passed by pointer, dead right after the call.
  { let pl={ let mut q=std::mem::MaybeUninit::<Req>::uninit(); let p=q.as_mut_ptr(); unsafe{ (&raw mut (*p).src).write(origin); (&raw mut (*p).ak).write(&a); (&raw mut (*p).order).write(*order); (&raw mut (*p).user).write(&us); } Exchange::place_perp(ex,*user,false,di,&k,p,0) }; pl.r } }
#[inline(never)] fn c1(ex:&mut Exchange<NPAD>,order:Order,t:u64,u:&u64,user:&Address)->u64{ match trade::<NPAD>(ex,order,vec![],Extra{rows:None,r:[0;4]},&t,u,user){ Ok(d)=>d.x[0], Err(_)=>3 } }
#[inline(never)] fn c2(ex:&mut Exchange<NPAD>,order:Order,t:&u64,u:u64,user:Address,e:Vec<[u64;4]>)->Res{ let v=trade::<NPAD>(ex,order,vec![],Extra{rows:Some(e),r:[4;4]},t,&u,&user)?; Ok(Done{rows:vec![],..v}) }
fn main(){ around::all(); black_box(c1 as fn(&mut Exchange<NPAD>,Order,u64,&u64,&Address)->u64); black_box(c2 as fn(&mut Exchange<NPAD>,Order,&u64,u64,Address,Vec<[u64;4]>)->Res); black_box(drop as fn(Error)); black_box(drop as fn(Origin)); black_box(drop as fn(Res));
  black_box(Exchange::<NPAD>::place_spot as fn(Order,Address,Origin,&mut Exchange<NPAD>)->Res); black_box(Exchange::<NPAD>::perp_book as fn(u64,&Exchange<NPAD>)->&Book); black_box(Exchange::<NPAD>::place_perp as fn(&mut Exchange<NPAD>,Address,bool,usize,&Kind,*mut Req,u64)->Placed); }

pub mod around { use super::*; macro_rules! users { ($($n:ident $k:literal)*)=>{ $(#[inline(never)] pub fn $n(m:&mut L1Map<u64,[u64;$k]>,k:u64)->Option<u64>{ match m { L1Map::Small(r)=>{ let at=r.binary_search_by(|(q,_)|q.cmp(&k)).ok()?; r.remove(at).map(|(_,v)|v[0]) } L1Map::Large(t)=>{ t.insert(k,[k;$k]); t.remove(&k).map(|v|v[0]) } } })* pub fn all()->[usize;0]{ $(black_box($n as fn(&mut L1Map<u64,[u64;$k]>,u64)->Option<u64>);)* [] } } }
users!(w1 1 w2 2 w3 3 w4 4 w5 5 w6 6); }
fn mul(a:u64,b:u64)->Option<u64>{ let (r,o)=a.overflowing_mul(b); if o||r>MAX {None} else {Some(r)} }
fn mul2(a:u64,b:u64)->Option<u64>{ let r=a.checked_mul(b)?; if r>MAX {None} else {Some(r)} }
fn mul3(a:u64,b:u64)->Option<u64>{ let (r,o)=a.overflowing_mul(b); if o|(r>MAX) {None} else {Some(r)} }
fn lim(a:Option<u64>)->Option<u64>{ match a { Some(r) if r>MAX=>None, x=>x } }
fn refuse(_o:Origin,e:Error)->Res{ Err(e) }
impl<const N:usize> Exchange<N>{ fn ok(&self,s:u64)->bool{ self.map.contains(&s) || self.meta.spots[s as usize].quote!=0 } }
fn guard<const N:usize,R>(ex:&mut Exchange<N>,s:u64,f:impl FnOnce(&mut Exchange<N>)->Result<R,Error>)->Result<R,Error>{ ex.tradable(s)?; f(ex) }
fn guard2<const N:usize,R>(ex:&mut Exchange<N>,s:u64,f:impl FnOnce(&mut Exchange<N>)->Result<R,Error>)->Result<R,Error>{ if !ex.ok(s) { return Err(Error::NoPair(s)) } f(ex) }

#[inline(always)] fn spx<const N:usize>(order:Order,user:&Address,origin:Origin,ex:&mut Exchange<N>)->Res{ Exchange::place_spot(order,*user,origin,ex) }
#[inline(always)] fn spu<const N:usize>(order:Order,user:Address,origin:Origin,ex:&mut Exchange<N>)->Res{ Exchange::place_spot(order,user,origin,ex) }
#[inline(always)] fn spr<const N:usize>(order:&Order,user:&Address,origin:Origin,ex:&mut Exchange<N>)->Res{ Exchange::place_spot(*order,*user,origin,ex) }
#[inline(always)] fn sp2x<const N:usize>(order:Order,user:&Address,origin:Origin,ex:&mut Exchange<N>)->Res{ let r=spx(order,user,origin,ex); r }

pub mod jemalloc_shim {
    use core::alloc::{GlobalAlloc, Layout};

    // Prefixed names: LLVM would treat a plain malloc / sdallocx declaration specially.
    unsafe extern "C" {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut u8;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: i32) -> *mut u8;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    const MIN_ALIGN: usize = 16;

    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= MIN_ALIGN && align <= size {
            0
        } else {
            align.trailing_zeros() as i32
        }
    }

    pub struct Jemalloc;

    // SAFETY: forwards to the C allocator ABI; the build only inspects code, nothing runs.
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            match flags(l.align(), l.size()) {
                0 => unsafe { malloc(l.size()) },
                f => unsafe { mallocx(l.size(), f) },
            }
        }

        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
    }

    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
}
