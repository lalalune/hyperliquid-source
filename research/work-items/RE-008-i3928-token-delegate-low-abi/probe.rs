//! Independently authored ABI candidate for #115 0x2c68bb0. NOT a byte match.
//! Helper declarations and the black-box error-drop body are contracts only.
//! Error variants and padding describe observed layouts, not recovered source names.
#![allow(dead_code,improper_ctypes)]
#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
#[repr(C)]
pub struct Time { day:i32, seconds:u32, nanos:u32 }
#[repr(u16)]
pub enum Error { Wide([u128;6])=0, Zero=0x33, Missing=0x10a, Last=0x1a1 }
impl Drop for Error { fn drop(&mut self) { drop_error(self) } }
#[inline(never)]
fn drop_error(e:&mut Error) {std::hint::black_box(e);}
fn ensure(ok:bool,e:Error)->Result<(),Error>{if ok {Ok(())}else{Err(e)}}
#[repr(C)]
pub struct Exchange { prefix:[u8;0x60], now:Time, pad:[u8;0x14], native:u32, pad2:[u8;0xb16], chain:u8, pad3:[u8;0x1ed], staking:[u8;0x308], minimum:u64 }
#[repr(C)]
pub struct Request { mode:Mode, amount:u64, now:Time, user:[u8;20], validator:[u8;20], chain:u8 }
#[repr(u64)]
pub enum Mode { Undelegate(u64), Unchecked(u64), Delegate(bool) }
unsafe extern "Rust" { fn ledger(s:&mut [u8;0x308],r:Request)->Result<(),Error>; fn registration(s:&[u8;0x308],v:[u8;20])->Result<Time,Error>; fn exempt(chain:u8)->&'static (); fn lookup(s:&(),v:&[u8;20])->Option<&'static ()>; fn deadline(t:Time,seconds:f64)->Time; }
#[unsafe(no_mangle)]
pub fn token_delegate(e:&mut Exchange,user:&[u8;20],validator:&[u8;20],amount:u64,kind:u8)->Result<(),Error> {
 ensure(e.native==1,Error::Missing)?;
 if amount==0 {return Err(Error::Zero)}
 let mode=match kind {
 0=>Mode::Delegate(false),
 1=>{ let minimum=if user==validator {
 let registered=unsafe {registration(&e.staking,*validator)}?;
 if unsafe {lookup(exempt(e.chain),validator)}.is_some() {e.minimum}
 else if unsafe {deadline(registered,31557600.0)}<e.now {0} else {e.minimum}
 } else {0}; Mode::Undelegate(minimum) },
 x=>Mode::Unchecked(x as u64),
 };
 unsafe {ledger(&mut e.staking, Request {chain:e.chain,now:e.now,user:*user,validator:*validator,amount,mode})}?;
 Ok(())
}
#[cfg(test)]
mod checks;
