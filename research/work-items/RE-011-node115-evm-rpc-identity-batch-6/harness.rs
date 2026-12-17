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
struct Plain;
struct Owned;
struct Estimate;
struct Call;
fn rejected() -> bool {
    black_box(false)
}
fn boxed<'a, T: 'a, const N: usize>(v: T) -> Boxed<'a, Reply<N>> {
    Box::pin(async move {
        black_box(v);
        black_box([0; N])
    })
}
impl PlainMethod for Plain {
    type Server = Server;
    type Params = Params;
    type Extensions = Extensions;
    type Args = u64;
    type Output = Reply<1>;
    fn parse(p: &Params) -> Result<u64, Reply<1>> {
        black_box(p);
        if rejected() {
            Err([1; 1])
        } else {
            Ok(black_box(1))
        }
    }
    fn call<'a>(s: &'a Server, a: u64, e: &'a Extensions) -> Boxed<'a, Reply<1>> {
        boxed((s, a, e))
    }
}
impl OwnedMethod for Owned {
    type Server = Server;
    type Params = Params;
    type Extensions = Extensions;
    type Arg = Vec<u64>;
    type Output = Reply<2>;
    fn parse(p: &Params) -> Result<(Vec<u64>,), Reply<2>> {
        black_box(p);
        if rejected() {
            Err([1; 2])
        } else {
            Ok(black_box((Vec::new(),)))
        }
    }
    fn call<'a>(s: &'a Server, a: Vec<u64>, e: &'a Extensions) -> Boxed<'a, Reply<2>> {
        boxed((s, a, e))
    }
}
impl EstimateMethod for Estimate {
    type Server = Server;
    type Params = Params;
    type Transaction = Vec<u64>;
    type State = Vec<u32>;
    type Output = Reply<3>;
    fn parse(p: &Params) -> Result<(Vec<u64>, Vec<u32>), Reply<3>> {
        black_box(p);
        if rejected() {
            Err([1; 3])
        } else {
            Ok(black_box((Vec::new(), Vec::new())))
        }
    }
    fn call(s: &Server, t: Vec<u64>, o: Vec<u32>) -> Boxed<'_, Reply<3>> {
        boxed((s, t, o))
    }
}
impl CallMethod for Call {
    type Server = Server;
    type Params = Params;
    type Transaction = Vec<u64>;
    type State = Vec<u32>;
    type Block = Vec<u16>;
    type Output = Reply<4>;
    fn parse(p: &Params) -> Result<(Vec<u64>, Vec<u32>, Vec<u16>), Reply<4>> {
        black_box(p);
        if rejected() {
            Err([1; 4])
        } else {
            Ok(black_box((Vec::new(), Vec::new(), Vec::new())))
        }
    }
    fn call(s: &Server, t: Vec<u64>, o: Vec<u32>, b: Vec<u16>) -> Boxed<'_, Reply<4>> {
        boxed((s, t, o, b))
    }
}
fn encode<const N: usize>(id: Id, r: Reply<N>, limit: usize, e: Extensions) -> Encoded {
    black_box((id, r, limit, e));
    black_box([0; 6])
}
type Entry =
    fn(Params, Id, Arc<Server>, Extensions, usize) -> Pin<Box<dyn Future<Output = Encoded>>>;
fn plain_route(
    p: Params,
    i: Id,
    s: Arc<Server>,
    e: Extensions,
    n: usize,
) -> Pin<Box<dyn Future<Output = Encoded>>> {
    Box::pin(respond(p, i, s, e, n, plain::<Plain>, encode))
}
fn owned_route(
    p: Params,
    i: Id,
    s: Arc<Server>,
    e: Extensions,
    n: usize,
) -> Pin<Box<dyn Future<Output = Encoded>>> {
    Box::pin(respond(p, i, s, e, n, owned::<Owned>, encode))
}
fn estimate_route(
    p: Params,
    i: Id,
    s: Arc<Server>,
    e: Extensions,
    n: usize,
) -> Pin<Box<dyn Future<Output = Encoded>>> {
    Box::pin(respond(
        p,
        i,
        s,
        e,
        n,
        |p, s, _| estimate::<Estimate>(p, s),
        encode,
    ))
}
fn simulate_route(
    p: Params,
    i: Id,
    s: Arc<Server>,
    e: Extensions,
    n: usize,
) -> Pin<Box<dyn Future<Output = Encoded>>> {
    Box::pin(respond(
        p,
        i,
        s,
        e,
        n,
        |p, s, _| simulate::<Call>(p, s),
        encode,
    ))
}
/// Called by the allocator-bearing executable that verify.py links.
pub fn entry() {
    for f in [
        plain_route as Entry,
        owned_route,
        estimate_route,
        simulate_route,
    ] {
        black_box(f);
    }
}
