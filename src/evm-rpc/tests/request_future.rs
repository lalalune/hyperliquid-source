use evm_rpc::request_future::*;
use std::{
    cell::RefCell,
    future::{pending, ready, Future},
    pin::pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
};

type Log = Rc<RefCell<Vec<&'static str>>>;
struct Guard(&'static str, Log);
impl Drop for Guard {
    fn drop(&mut self) {
        self.1.borrow_mut().push(self.0)
    }
}
impl Clone for Guard {
    fn clone(&self) -> Self {
        Guard("copied extensions", self.1.clone())
    }
}
struct Server(Log);
impl Drop for Server {
    fn drop(&mut self) {
        self.0.borrow_mut().push("server")
    }
}
struct Params(Guard, Mode);
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Reject,
    Wait,
    Reply,
}
fn handler<'a, T: 'a>(mode: Mode, log: &Log, held: T) -> Boxed<'a, i32> {
    let guard = Guard("handler", log.clone());
    Box::pin(async move {
        let _held = (guard, held);
        if mode == Mode::Wait {
            pending::<()>().await
        }
        7
    })
}

struct Plain;
impl PlainMethod for Plain {
    type Server = Server;
    type Params = Params;
    type Extensions = Guard;
    type Args = Mode;
    type Output = i32;
    fn parse(p: &Params) -> Result<Mode, i32> {
        if p.1 == Mode::Reject {
            Err(-32602)
        } else {
            Ok(p.1)
        }
    }
    fn call<'a>(s: &'a Server, m: Mode, e: &'a Guard) -> Boxed<'a, i32> {
        assert_eq!(e.0, "copied extensions");
        handler(m, &s.0, ())
    }
}
struct Owned;
impl OwnedMethod for Owned {
    type Server = Server;
    type Params = Params;
    type Extensions = Guard;
    type Arg = (Mode, Guard);
    type Output = i32;
    fn parse(p: &Params) -> Result<((Mode, Guard),), i32> {
        if p.1 == Mode::Reject {
            return Err(-32602);
        }
        Ok(((p.1, Guard("argument", p.0 .1.clone())),))
    }
    fn call<'a>(s: &'a Server, a: (Mode, Guard), _: &'a Guard) -> Boxed<'a, i32> {
        handler(a.0, &s.0, a.1)
    }
}
struct Simulation;
impl EstimateMethod for Simulation {
    type Server = Server;
    type Params = Params;
    type Transaction = (Mode, Guard);
    type State = Guard;
    type Output = i32;
    fn parse(p: &Params) -> Result<((Mode, Guard), Guard), i32> {
        let g = |name| Guard(name, p.0 .1.clone());
        if p.1 == Mode::Reject {
            Err(-32602)
        } else {
            Ok(((p.1, g("transaction")), g("state")))
        }
    }
    fn call(s: &Server, t: (Mode, Guard), o: Guard) -> Boxed<'_, i32> {
        handler(t.0, &s.0, (t.1, o))
    }
}
impl CallMethod for Simulation {
    type Server = Server;
    type Params = Params;
    type Transaction = (Mode, Guard);
    type State = Guard;
    type Block = Guard;
    type Output = i32;
    fn parse(p: &Params) -> Result<((Mode, Guard), Guard, Guard), i32> {
        let (t, s) = <Self as EstimateMethod>::parse(p)?;
        Ok((t, s, Guard("block", p.0 .1.clone())))
    }
    fn call(s: &Server, t: (Mode, Guard), o: Guard, b: Guard) -> Boxed<'_, i32> {
        handler(t.0, &s.0, (t.1, o, b))
    }
}

/// Poll once, returning the reply and the releases before and after the drop.
fn run<F: Future<Output = i32>>(
    mode: Mode,
    start: impl FnOnce(Params, Arc<Server>, Guard) -> F,
) -> (Option<i32>, Vec<&'static str>, Vec<&'static str>) {
    let log = Log::default();
    let guard = |name| Guard(name, log.clone());
    let reply;
    let before;
    {
        let request = respond(
            Params(guard("params"), mode),
            guard("id"),
            Arc::new(Server(log.clone())),
            guard("extensions"),
            64,
            start,
            |id, reply, limit, e| {
                assert_eq!((id.0, limit, e.0), ("id", 64, "extensions"));
                id.1.borrow_mut().push("encode");
                reply
            },
        );
        let mut request = pin!(request);
        reply = match request
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        };
        before = log.take();
    }
    (reply, before, log.take())
}

#[test]
fn cancelled_handler_releases_request_state_in_frame_order() {
    let (reply, before, after) = run(Mode::Wait, plain::<Plain>);
    assert_eq!((reply, before.len()), (None, 0));
    assert_eq!(
        after,
        [
            "handler",
            "params",
            "server",
            "copied extensions",
            "extensions",
            "id"
        ]
    );
    let (_, before, after) = run(Mode::Wait, owned::<Owned>);
    assert!(before.is_empty());
    assert_eq!(after.iter().filter(|s| **s == "argument").count(), 1);
    assert_eq!(after[..2], ["handler", "argument"]);
}

#[test]
fn simulations_do_not_retain_extensions_while_pending() {
    let (reply, before, after) = run(Mode::Wait, |p, s, _| estimate::<Simulation>(p, s));
    assert_eq!((reply, before), (None, vec!["copied extensions"]));
    assert_eq!(
        after,
        [
            "handler",
            "transaction",
            "state",
            "params",
            "server",
            "extensions",
            "id"
        ]
    );
    let (reply, before, after) = run(Mode::Wait, |p, s, _| simulate::<Simulation>(p, s));
    assert_eq!((reply, before), (None, vec!["copied extensions"]));
    assert_eq!(
        after,
        [
            "handler",
            "transaction",
            "state",
            "block",
            "params",
            "server",
            "extensions",
            "id"
        ]
    );
}

#[test]
fn rejected_parameters_answer_without_a_handler() {
    for (reply, before, _) in [
        run(Mode::Reject, plain::<Plain>),
        run(Mode::Reject, owned::<Owned>),
        run(Mode::Reject, |p, s, _| estimate::<Simulation>(p, s)),
        run(Mode::Reject, |p, s, _| simulate::<Simulation>(p, s)),
    ] {
        assert_eq!(reply, Some(-32602));
        assert!(!before.contains(&"handler"));
        assert!(before.contains(&"encode"));
    }
}

#[test]
fn completion_releases_the_handler_state_before_encoding() {
    let (reply, before, after) = run(Mode::Reply, owned::<Owned>);
    assert_eq!(reply, Some(7));
    let encode = before.iter().position(|s| *s == "encode").unwrap();
    assert_eq!(
        before[..encode],
        [
            "handler",
            "argument",
            "params",
            "server",
            "copied extensions"
        ]
    );
    assert!(after.is_empty());
}

#[test]
fn unpolled_request_releases_every_capture_once() {
    let log = Log::default();
    let guard = |name| Guard(name, log.clone());
    drop(respond(
        guard("params"),
        guard("id"),
        Arc::new(Server(log.clone())),
        guard("extensions"),
        0,
        |_, _, _| ready(0),
        |_, r: i32, _, _| r,
    ));
    let mut seen = log.take();
    seen.sort();
    assert_eq!(seen, ["extensions", "id", "params", "server"]);
}
