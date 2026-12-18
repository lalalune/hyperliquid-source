// SPDX-License-Identifier: MIT
// Independently authored control/ownership contract; helpers remain boundaries.
use std::cell::RefCell;
use std::rc::Rc;
pub const ABSENT: u64 = 0x8000_0000_0000_0005;
pub type Value = [u64; 9];
pub type Content = [u64; 22];
pub type Output = [u64; 23];
pub trait Helpers {
    fn number(&self, value: Value) -> (u64, u64);
    fn content(&self, value: Value) -> Content;
    fn length_error(&self, actual: usize) -> u64;
    fn drop_content(&self, value: Content);
    fn drop_remaining(&self, consumed: usize, total: usize);
}
struct Remaining<'a, H: Helpers> { h: &'a H, consumed: usize, total: usize }
impl<H: Helpers> Drop for Remaining<'_, H> {
    fn drop(&mut self) { self.h.drop_remaining(self.consumed, self.total); }
}
struct Owned<'a, H: Helpers> { h: &'a H, value: Option<Content> }
impl<H: Helpers> Drop for Owned<'_, H> {
    fn drop(&mut self) { if let Some(v) = self.value.take() { self.h.drop_content(v); } }
}
fn error(payload: u64) -> Output { let mut o=[0;23]; o[0]=7; o[1]=payload; o }
pub fn decode<H: Helpers>(input: &[Value], h: &H) -> Output {
    let mut rest=Remaining { h, consumed: 0, total: input.len() };
    let Some(first)=input.first() else { return error(h.length_error(0)); };
    rest.consumed=1;
    if first[0]==ABSENT { return error(h.length_error(0)); }
    let (tag,index)=h.number(*first);
    if tag==1 { return error(index); }
    if tag==u64::MAX { return error(h.length_error(0)); }
    let Some(second)=input.get(1) else { return error(h.length_error(1)); };
    rest.consumed=2;
    if second[0]==ABSENT { return error(h.length_error(1)); }
    let value=h.content(*second);
    if value[0]==7 { return error(value[1]); }
    let mut owned=Owned { h, value: Some(value) };
    let mut out=[0;23]; out[..22].copy_from_slice(&value); out[22]=index;
    if input.len()!=2 { return error(h.length_error(input.len())); }
    owned.value=None; // ownership moves to the caller with the output
    out
}
#[derive(Clone)]
pub struct Probe { pub log: Rc<RefCell<Vec<String>>>, pub number_tag:u64, pub payload:u64,
    pub content_tag:u64, pub panic_at:u8 }
impl Probe {
    pub fn note(&self,s:String) { self.log.borrow_mut().push(s); }
}
impl Helpers for Probe {
    fn number(&self,_:Value)->(u64,u64) { self.note("number".into()); if self.panic_at==1 { panic!("number") }; (self.number_tag,self.payload) }
    fn content(&self,_:Value)->Content { self.note("content".into()); if self.panic_at==2 { panic!("content") }; let mut v=[0;22]; v[0]=self.content_tag; v[1]=0xabc; for i in 2..22 {v[i]=100+i as u64;} v }
    fn length_error(&self,n:usize)->u64 { self.note(format!("length:{n}")); if self.panic_at==3 { panic!("length") }; 0x1000+n as u64 }
    fn drop_content(&self,_:Content) { self.note("drop-content".into()); }
    fn drop_remaining(&self,n:usize,total:usize) { self.note(format!("drop-rest:{n}:{total}")); }
}
#[cfg(test)] mod tests {
    use super::*;
    fn p(t:u64,c:u64,x:u8)->Probe { Probe {log:Rc::new(RefCell::new(vec![])),number_tag:t,payload:u64::MAX,content_tag:c,panic_at:x} }
    #[test] fn success_transfers_all_words() { let h=p(0,3,0); let o=decode(&[[0;9];2],&h); assert_eq!(o[0],3); assert_eq!(o[1],0xabc); for i in 2..22 {assert_eq!(o[i],100+i as u64);} assert_eq!(o[22],u64::MAX); assert_eq!(*h.log.borrow(),["number","content","drop-rest:2:2"]); }
    #[test] fn overlong_drops_content_before_iterator() { let h=p(0,3,0); assert_eq!(decode(&[[0;9];3],&h)[..2],[7,0x1003]); assert_eq!(*h.log.borrow(),["number","content","length:3","drop-content","drop-rest:2:3"]); }
    #[test] fn content_error_precedes_excess() { let h=p(0,7,0); assert_eq!(decode(&[[0;9];3],&h)[..2],[7,0xabc]); assert_eq!(*h.log.borrow(),["number","content","drop-rest:2:3"]); }
    #[test] fn number_error_precedes_missing_second() { let h=p(1,3,0); assert_eq!(decode(&[[0;9]],&h)[..2],[7,u64::MAX]); assert_eq!(*h.log.borrow(),["number","drop-rest:1:1"]); }
    #[test] fn sentinel_consumption() { for position in 0..2 { let h=p(0,3,0); let mut v=[[0;9];2];v[position][0]=0x8000_0000_0000_0005; assert_eq!(decode(&v,&h)[1],0x1000+position as u64); assert_eq!(h.log.borrow().last().unwrap(),&format!("drop-rest:{}:2",position+1)); } }
    #[test] fn helper_none_tag() { let h=p(u64::MAX,3,0); assert_eq!(decode(&[[0;9];2],&h)[1],0x1000); assert_eq!(*h.log.borrow(),["number","length:0","drop-rest:1:2"]); }
    #[test] fn unwind_releases_only_acquired_ownership() { for (panic_at,n,expected) in [(1,2,vec!["number","drop-rest:1:2"]),(2,2,vec!["number","content","drop-rest:2:2"]),(3,3,vec!["number","content","length:3","drop-content","drop-rest:2:3"]),(3,0,vec!["length:0","drop-rest:0:0"])] { let h=p(0,3,panic_at); assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||decode(&vec![[0;9];n],&h))).is_err()); assert_eq!(*h.log.borrow(),expected); } }
}
