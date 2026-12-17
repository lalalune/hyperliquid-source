// MIT. Native-layout adapter for the composed token scaling path.
#[path="../../../src/node115-assets/src/meta/scale_map.rs"] pub mod map;
use map::Map;
use core::num::NonZeroU64;
#[path = "../../../src/node115-assets/src/scaled_product.rs"]
#[allow(dead_code)] mod kernel;
#[repr(C)]
pub struct Token {pub opaque:[u64;9],pub size:u8,pub wei:u8,pub tail:[u8;0x158-0x4a]}
impl Token {
 fn factor(&self)->Option<NonZeroU64>{
  let n=self.wei.checked_sub(self.size)?;
  NonZeroU64::new(10).unwrap().checked_pow(n.into())
 }
}
#[repr(C)]
pub struct Meta {pub prefix:[u64;3],pub tokens:Vec<Token>,pub rest:[u8;0x288-0x30],pub params:Map<u64,u64>}
#[inline(never)]
pub(crate) fn multiply(a:u64,token:usize,b:u64,meta:&Meta)->Option<u64>{
 let d=if token==0 {NonZeroU64::new(1).unwrap()} else {meta.tokens.get(token).unwrap().factor().unwrap()};
 let (ok,value)=kernel::token_mul_floor(a,b,d);
 (ok!=0).then_some(value)
}
#[inline(never)]
#[unsafe(no_mangle)]
pub fn fallback(meta:&Meta,token:usize)->u64{
 let tokens:&[Token]=&meta.tokens;
 let wei=unwrap_token(tokens.get(0)).wei;
 let size=unwrap_token(tokens.get(token)).size;
 let decimals=wei-size;
 10u64.checked_pow(decimals.into()).unwrap()
}
#[unsafe(no_mangle)]
pub fn clamped(meta:&Meta,token:usize,qty:u64)->u64{
 let param=meta.params.get(&(token as u64)).copied().unwrap_or_else(||fallback(meta,token));
 if let Some(result)=multiply(qty,token,param,meta) {
 if result<u64::MAX/100 {return result;}
 }
 qty
}

pub fn retain_abi(){std::hint::black_box(multiply as fn(u64,usize,u64,&Meta)->Option<u64>);}
#[inline] fn unwrap_token(t:Option<&Token>)->&Token {t.unwrap()}
