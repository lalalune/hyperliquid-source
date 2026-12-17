//! Offline tests of the independently authored model; never target execution.
mod request_future;
use request_future::*;
use std::{cell::RefCell, future::Future, pin::Pin, rc::Rc, sync::Arc, task::{Context, Poll, Waker}};
type Log = Rc<RefCell<Vec<&'static str>>>;
struct Tracked { log: Log, label: &'static str }
impl Drop for Tracked { fn drop(&mut self) { self.log.borrow_mut().push(self.label); } }
struct Params { value: Tracked, reject: bool, ready: bool, panic_drop: bool }
struct Handler<'a> { server: &'a Tracked, arg: Tracked, ready: bool, panic_drop: bool }
impl Future for Handler<'_> {
    type Output = u8;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> {
        let _ = &self.server;
        if self.ready { Poll::Ready(7) } else { Poll::Pending }
    }
}
impl Drop for Handler<'_> { fn drop(&mut self) { self.arg.log.borrow_mut().push("handler"); if self.panic_drop { panic!("model handler drop"); } } }
struct Method;
impl ForwardMethod for Method {
    type Server=Tracked; type Params=Params; type Arg=(Tracked,bool,bool); type Output=u8;
    fn parse(p:&Params)->Result<(Self::Arg,),u8> {
        p.value.log.borrow_mut().push("parse");
        if p.reject {Err(9)} else {Ok(((Tracked{log:p.value.log.clone(),label:"arg"},p.ready,p.panic_drop),))}
    }
    fn call(s:&Tracked,(arg,ready,panic_drop):Self::Arg)->Boxed<'_,u8> {
        s.log.borrow_mut().push("call");Box::pin(Handler{server:s,arg,ready,panic_drop})
    }
}
fn inputs(reject:bool,ready:bool,panic_drop:bool)->(Log,Params,Arc<Tracked>) {
    let l=Rc::new(RefCell::new(vec![]));
    (l.clone(),Params{value:Tracked{log:l.clone(),label:"params"},reject,ready,panic_drop},Arc::new(Tracked{log:l,label:"server"}))
}
fn poll<F:Future>(f:Pin<&mut F>)->Poll<F::Output> {f.poll(&mut Context::from_waker(Waker::noop()))}
#[test] fn unpolled() { let(l,p,s)=inputs(false,false,false);drop(forward::<Method>(p,s));assert_eq!(*l.borrow(),["params","server"]); }
#[test] fn rejected() { let(l,p,s)=inputs(true,false,false);let mut f=Box::pin(forward::<Method>(p,s));assert_eq!(poll(f.as_mut()),Poll::Ready(9));drop(f);assert_eq!(*l.borrow(),["parse","params","server"]); }
#[test] fn pending_cancel() { let(l,p,s)=inputs(false,false,false);let mut f=Box::pin(forward::<Method>(p,s));assert_eq!(poll(f.as_mut()),Poll::Pending);drop(f);assert_eq!(*l.borrow(),["parse","call","handler","arg","params","server"]); }
#[test] fn completed() { let(l,p,s)=inputs(false,true,false);let mut f=Box::pin(forward::<Method>(p,s));assert_eq!(poll(f.as_mut()),Poll::Ready(7));drop(f);assert_eq!(*l.borrow(),["parse","call","handler","arg","params","server"]); }
#[test] fn repeated_pending() { let(l,p,s)=inputs(false,false,false);let mut f=Box::pin(forward::<Method>(p,s));for _ in 0..3 {assert_eq!(poll(f.as_mut()),Poll::Pending);}drop(f);assert_eq!(*l.borrow(),["parse","call","handler","arg","params","server"]); }
#[test] fn shared_server() { let(l,p,s)=inputs(false,false,false);let keep=s.clone();let mut f=Box::pin(forward::<Method>(p,s));assert_eq!(poll(f.as_mut()),Poll::Pending);drop(f);assert!(!l.borrow().contains(&"server"));drop(keep);assert_eq!(l.borrow().last(),Some(&"server")); }
#[test] fn unwind_cleanup() { let(l,p,s)=inputs(false,false,true);let mut f=Box::pin(forward::<Method>(p,s));assert_eq!(poll(f.as_mut()),Poll::Pending);assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||drop(f))).is_err());assert_eq!(*l.borrow(),["parse","call","handler","arg","params","server"]); }
struct Extensions(Tracked);
impl Clone for Extensions {
    fn clone(&self)->Self {Self(Tracked{log:self.0.log.clone(),label:"extension-copy"})}
}
#[test] fn wrapper_cancel() {
    let(l,p,s)=inputs(false,false,false);
    let id=Tracked{log:l.clone(),label:"id"};
    let ext=Extensions(Tracked{log:l.clone(),label:"extensions"});
    let mut f=Box::pin(respond(p,id,s,ext,32,|p,s,_|forward::<Method>(p,s),|id,r,_,e|{drop(e);drop(id);r}));
    assert_eq!(poll(f.as_mut()),Poll::Pending);drop(f);
    assert_eq!(*l.borrow(),["extension-copy","parse","call","handler","arg","params","server","extensions","id"]);
}
#[test] fn wrapper_unpolled() {
    let(l,p,s)=inputs(false,false,false);
    let id=Tracked{log:l.clone(),label:"id"};
    let ext=Extensions(Tracked{log:l.clone(),label:"extensions"});
    drop(respond(p,id,s,ext,32,|p,s,_|forward::<Method>(p,s),|id,r,_,e|{drop(e);drop(id);r}));
    assert_eq!(*l.borrow(),["params","server","extensions","id"]);
}
