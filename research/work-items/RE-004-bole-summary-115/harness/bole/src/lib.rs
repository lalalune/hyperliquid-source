//! Borrow and lend positions against reserves. 0x2bbc750 is `state::summary`.
use base::*;
pub const SCALE:u64=100_000_000_000_000;
#[derive(Clone,Copy,Debug)]
#[repr(u8)]
pub enum Error{E0,E1,ZeroInput,Overflow,E4,E5,DivisionByZero,Value,E8,Missing,E10}
pub type MathError=Error;
#[inline]
fn checked(input:u64,q:u128)->Result<u64,MathError>{
    u64::try_from(q).map_err(|_|MathError::Overflow).and_then(|out|{if input==0&&out!=0{return Err(MathError::ZeroInput)}Ok(out)})
}
#[inline]
fn mul_div(input:u64,by:u64,d:u64,up:bool)->Result<u64,MathError>{
    if d==0{return Err(MathError::DivisionByZero)}
    let p=input as u128*by as u128;let d=d as u128;
    checked(input,if up{p.div_ceil(d)}else{p/d})
}
#[inline]
fn fraction(a:u64,f:u64)->Result<u64,MathError>{u64::try_from(a as u128*f as u128/SCALE as u128).map_err(|_|MathError::Overflow)}
#[repr(C)]
pub struct Leg{pub carried:u64,pub shares:u64}
#[repr(C)]
pub struct Position{pub borrow:Leg,pub supply:Leg}
#[repr(C)]
pub struct Side{pub shares:u64,pub unread:[u64;2],pub index:u64}
#[repr(C)]
pub struct Reserve{pub ltv:Option<u64>,pub price:u64,pub unread:[u64;5],pub borrow:Side,pub supply:Side,pub tail:[u64;6]}
const _:()=assert!(size_of::<Reserve>()==0xb0);
impl Side{
    #[inline] fn down(&self,s:u64)->Result<u64,MathError>{mul_div(s,self.index,SCALE,false)}
}
/// Two thirds of the way from `l` to one. Below one half the rate that keeps 3l/(1+2l).
#[inline]
fn a3(l:u64)->u64{
    if l>=SCALE/2{((l as u128+2*SCALE as u128)/3) as u64}else{(l as u128*(3*SCALE) as u128/(SCALE+2*l) as u128) as u64}
}
/// Half way from `l` to one. Below one half 2l/(1+l).
#[inline]
fn a2(l:u64)->u64{
    if l>=SCALE/2{((l as u128+SCALE as u128)/2) as u64}else{(l as u128*(2*SCALE) as u128/(SCALE+l) as u128) as u64}
}
pub mod state;
pub use state::*;
pub mod company;
#[cfg(test)]
mod tests;

#[derive(Clone,Copy,PartialEq,Eq)]
pub enum SideKind{Supply,Borrow}
