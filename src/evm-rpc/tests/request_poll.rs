use evm_rpc::{decode_arguments, request_poll::*};
use std::{
    cell::RefCell,
    future::poll_fn,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
};

type Seen = Rc<RefCell<Vec<String>>>;

/// Parameters hold text in either form. `!` is a value that cannot be read.
struct Params {
    object: bool,
    values: Vec<&'static str>,
}
struct Sequence(std::vec::IntoIter<&'static str>);
trait Decode: Sized {
    fn decode(text: &str) -> Result<Self, String>;
}
impl Decode for u64 {
    fn decode(text: &str) -> Result<u64, String> {
        text.parse().map_err(|_| format!("bad {text}"))
    }
}
impl Decode for bool {
    fn decode(text: &str) -> Result<bool, String> {
        text.parse().map_err(|_| format!("bad {text}"))
    }
}
struct ParamsObject {
    number: u64,
    full: bool,
}
impl Params {
    fn is_object(&self) -> bool {
        self.object
    }
    fn parse(&self) -> Result<ParamsObject, String> {
        // Object fields are found by name, so their order is irrelevant.
        Ok(ParamsObject { full: Decode::decode(self.values[0])?, number: Decode::decode(self.values[1])? })
    }
    fn sequence(&self) -> Sequence {
        Sequence(self.values.clone().into_iter())
    }
}
impl Sequence {
    fn next<T: Decode>(&mut self) -> Result<T, String> {
        self.0.next().ok_or("missing".to_string()).and_then(T::decode)
    }
}

#[derive(Debug, PartialEq)]
struct Payload(Result<u64, String>);
impl Payload {
    fn error(error: String) -> Self {
        Payload(Err(error))
    }
}
#[derive(Debug, PartialEq)]
struct Encoded(u8, Payload, usize, Option<&'static str>);
impl Reply for Payload {
    type Id = u8;
    type Payload = Payload;
    type Response = Encoded;
    fn into_payload(self) -> Payload {
        self
    }
    fn encode(id: u8, payload: Payload, limit: usize) -> Encoded {
        Encoded(id, payload, limit, None)
    }
}
impl Response for Encoded {
    type Extensions = &'static str;
    fn with_extensions(self, extensions: &'static str) -> Self {
        Encoded(self.0, self.1, self.2, Some(extensions))
    }
}

thread_local!(static LOG: Seen = Seen::default());
fn note(text: String) {
    LOG.with(|log| log.borrow_mut().push(text))
}
fn rejected(name: &str, ty: &str, error: &String, optional: bool) {
    note(format!("{name}:{ty}:{error}:{optional}"))
}
fn rejected_object(error: &String) {
    note(format!("object:{error}"))
}

fn run(object: bool, values: &[&'static str]) -> (Encoded, usize, Vec<String>) {
    LOG.with(|log| log.borrow_mut().clear());
    let params = Params { object, values: values.to_vec() };
    let mut future = serve(params, 7, Arc::new(100u64), "request", 64, |params: Params, server: Arc<u64>, _| async move {
        let (number, full) = decode_arguments!(params, Payload, rejected, rejected_object, number: u64, full: bool);
        let mut waited = false;
        poll_fn(|_| if std::mem::replace(&mut waited, true) { Poll::Ready(()) } else { Poll::Pending }).await;
        Payload(Ok(*server + number + full as u64))
    });
    let mut cx = Context::from_waker(Waker::noop());
    let mut pending = 0;
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(reply) => return (reply, pending, LOG.with(|log| log.borrow().clone())),
            Poll::Pending => pending += 1,
        }
    }
}

#[test]
fn positional_arguments_follow_declaration_order() {
    let (reply, pending, log) = run(false, &["5", "true"]);
    assert_eq!(reply, Encoded(7, Payload(Ok(106)), 64, Some("request")));
    assert_eq!((pending, log.len()), (1, 0));
}

#[test]
fn object_arguments_are_read_together() {
    assert_eq!(run(true, &["false", "5"]).0 .1, Payload(Ok(105)));
    let (reply, pending, log) = run(true, &["false", "x"]);
    assert_eq!(reply, Encoded(7, Payload(Err("bad x".into())), 64, Some("request")));
    assert_eq!((pending, log), (0, vec!["object:bad x".to_string()]));
}

#[test]
fn first_bad_positional_argument_answers_without_a_handler() {
    let (reply, pending, log) = run(false, &["x", "y"]);
    assert_eq!(reply, Encoded(7, Payload(Err("bad x".into())), 64, Some("request")));
    assert_eq!((pending, log), (0, vec!["number:u64:bad x:false".to_string()]));
    let (reply, _, log) = run(false, &["5"]);
    assert_eq!(reply.1, Payload(Err("missing".into())));
    assert_eq!(log, ["full:bool:missing:false"]);
}
