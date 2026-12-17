#![forbid(unsafe_code)]
//! Offline ABI models. Only the request future destructors are compared.
#![allow(dead_code)]
use std::{any::TypeId, borrow::Cow, collections::HashMap, hash::BuildHasherDefault};
use std::{future::Future, hint::black_box, pin::Pin, sync::Arc};
use support::Server;
mod request_future;
use request_future::*;

type Params = Option<Cow<'static, str>>;
enum Id {
    Null,
    Number(u64),
    Text(Cow<'static, str>),
}
// Type-keyed extension values, whose keys are already hashes.
#[derive(Default, Clone, Copy)]
struct IdHasher(u64);
impl std::hash::Hasher for IdHasher {
    fn write(&mut self, _: &[u8]) {
        unreachable!()
    }
    fn write_u64(&mut self, id: u64) {
        self.0 = id
    }
    fn finish(&self) -> u64 {
        self.0
    }
}
trait Value: Send + Sync {
    fn copy(&self) -> Box<dyn Value>;
}
impl Clone for Box<dyn Value> {
    fn clone(&self) -> Self {
        (**self).copy()
    }
}
type Extensions = Option<Box<HashMap<TypeId, Box<dyn Value>, BuildHasherDefault<IdHasher>>>>;

// Each method decodes to its own reply type, so no boxed handler type is shared.
type Reply<const N: usize> = [u64; N];
type Encoded = [u64; 6];
struct Forward;
impl ForwardMethod for Forward {
    type Server = Server;
    type Params = Params;
    type Arg = Vec<u8>;
    type Output = Reply<4>;
    fn parse(p: &Params) -> Result<(Vec<u8>,), Reply<4>> {
        black_box(p);
        if black_box(false) { Err([1; 4]) } else { Ok(black_box((Vec::new(),))) }
    }
    fn call(s: &Server, a: Vec<u8>) -> Boxed<'_, Reply<4>> {
        Box::pin(async move { black_box((s, a)); black_box([0; 4]) })
    }
}
fn encode<const N: usize>(id: Id, r: Reply<N>, limit: usize, e: Extensions) -> Encoded {
    black_box((id, r, limit, e));
    black_box([0; 6])
}
type Entry =
    fn(Params, Id, Arc<Server>, Extensions, usize) -> Pin<Box<dyn Future<Output = Encoded>>>;
fn forward_route(p: Params, i: Id, s: Arc<Server>, e: Extensions, n: usize)
    -> Pin<Box<dyn Future<Output = Encoded>>> {
    Box::pin(respond(p, i, s, e, n, |p, s, _| forward::<Forward>(p, s), encode))
}
pub fn entry() { black_box(forward_route as Entry); }
