// RE-001 3906: layout stand-ins for the node startup task that serves an axum Router through a hyper Server.
// The #115 future (0x280 bytes, spawned through base/src/lu.rs) holds the Router (0xc0 bytes) as its upvar at +0x0,
// the Server future (0x1b8 bytes) at +0xc0 and the state byte at +0x278. Router and Server here are std-only types
// of those sizes whose drop glue stays out of line, as drop_in_place::<RouterInner<()>> (0x2ab04c0) and
// drop_in_place::<hyper Server<AddrIncoming, ...>> (0x2aa9cd0) are in #115. Only serve's drop glue is compared.
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
pub struct Router { pub routes: Vec<String>, pub nest: BTreeMap<String, String>, pub by_path: HashMap<String, Vec<u8>>, pub fallback: Box<dyn Fn() + Send>, pub state: Arc<Mutex<u64>>, pub prefix: String, pub bodies: Vec<Vec<u8>>, pub names: Vec<String> }
pub struct Server { pub router: Router, pub conns: HashMap<u64, String>, pub tree: BTreeMap<u64, String>, pub exec: Box<dyn Fn() + Send>, pub log: Vec<String>, pub shared: Arc<Mutex<Vec<u8>>>, pub queue: VecDeque<String>, pub hook: Option<Box<dyn Fn() + Send>>, pub addr: String, pub buf: Vec<u8>, pub n: u64, pub groups: Vec<Vec<String>> }
impl Router { pub fn new() -> Self { Router { routes: vec![], nest: BTreeMap::new(), by_path: HashMap::new(), fallback: Box::new(|| ()), state: Arc::new(Mutex::new(0)), prefix: String::new(), bodies: vec![], names: vec![] } } }
impl Server { pub fn serve(router: Router) -> Self { Server { router, conns: HashMap::new(), tree: BTreeMap::new(), exec: Box::new(|| ()), log: vec![], shared: Arc::new(Mutex::new(vec![])), queue: VecDeque::new(), hook: None, addr: String::new(), buf: vec![], n: 0, groups: vec![] } } }
impl Future for Server { type Output = (); #[inline(never)] fn poll(self: Pin<&mut Self>, _c: &mut Context<'_>) -> Poll<()> { if std::hint::black_box(self.n) == 0 { Poll::Pending } else { Poll::Ready(()) } } }
#[inline(never)]
pub fn drop_router(r: Router) { drop(std::hint::black_box(r)) }
#[inline(never)]
pub fn drop_server(s: Server) { drop(std::hint::black_box(s)) }
pub fn serve(router: Router) -> impl Future<Output = ()> { async move { Server::serve(router).await } }
#[inline(never)]
pub fn spawn<F: Future<Output = ()>>(f: F) { let mut b = Box::pin(f); let mut c = Context::from_waker(Waker::noop()); let _ = b.as_mut().poll(&mut c); drop(b); }
fn main() { spawn(serve(std::hint::black_box(Router::new()))); drop_router(Router::new()); drop_server(Server::serve(Router::new())); }
