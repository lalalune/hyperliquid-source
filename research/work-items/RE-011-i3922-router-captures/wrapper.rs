//! MIT. Router state boundaries from the two paired service tables.
#![allow(dead_code)]
use jsonrpsee_core::server::Methods;
use std::{hint::black_box, sync::Arc};
use support::{Data, Limit};
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
type Response = Pin<Box<dyn Future<Output = ()>>>;
struct Wait([u64; 93]);
struct Other([u64; 92]);
impl Future for Other {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        black_box(self);
        Poll::Pending
    }
}
impl Future for Wait {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        black_box(self);
        Poll::Pending
    }
}
#[repr(C)]
struct Mapped {
    state: u64,
    inner: Response,
    then: fn(()),
}
impl Future for Mapped {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        this.inner.as_mut().poll(cx).map(this.then)
    }
}
fn transform(_: ()) {
    black_box(());
}
trait Service {
    fn ready(&self) -> std::task::Poll<Result<(), std::convert::Infallible>>;
    fn call(&self, request: Request) -> Response;
    fn clone_box(&self) -> Box<dyn Service>;
}
#[derive(Clone)]
struct MapFuture<S>(S);
struct Adapted<S>(MapFuture<S>);
impl<S: Clone + Fn() + 'static> Service for Adapted<S> {
    fn ready(&self) -> std::task::Poll<Result<(), std::convert::Infallible>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn call(&self, request: Request) -> Response {
        let service = self.0 .0.clone();
        let inner = Box::pin(async move {
            let service = service;
            let request = request;
            let marker = black_box(1u64);
            Wait([0; 93]).await;
            Other([0; 92]).await;
            black_box((&request, &service));
            black_box(&marker);
        });
        Box::pin(Mapped {
            state: 0,
            inner,
            then: transform,
        })
    }
    fn clone_box(&self) -> Box<dyn Service> {
        Box::new(Self(self.0.clone()))
    }
}
fn boxed<S: Clone + Fn() + 'static>(s: S) -> Box<dyn Service> {
    Box::new(Adapted(MapFuture(s)))
}
#[derive(Clone)]
struct Factory<S>(S, fn(S) -> Box<dyn Service>);
#[repr(C)]
struct Request<T = u64>(bool, [T; 33]);
impl<T> Drop for Request<T> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
        black_box(&self.0);
    }
}
struct Pending {
    request: Request,
    service: Box<dyn Service>,
    done: bool,
    response: Option<(Box<dyn Service>, [u64; 2])>,
}
trait Make {
    fn copy(&self) -> Box<dyn Make>;
    fn build(self: Box<Self>) -> Box<dyn Service>;
    fn shared(self: Box<Self>, request: Request) -> Pending;
}
impl<S: Clone + 'static> Make for Factory<S> {
    fn copy(&self) -> Box<dyn Make> {
        Box::new(self.clone())
    }
    fn build(self: Box<Self>) -> Box<dyn Service> {
        (self.1)(self.0)
    }
    fn shared(self: Box<Self>, request: Request) -> Pending {
        let service = self.build();
        prepare(&*service, request)
    }
}
fn retain<S: Clone + Fn() + 'static>(service: S) -> Box<dyn Make> {
    black_box(std::ptr::drop_in_place::<S> as unsafe fn(_));
    Box::new(Factory(service, boxed))
}
fn create(data: Arc<Data>, limit: Arc<Limit>, methods: Methods) -> Box<dyn Make> {
    retain(move || {
        black_box((&data, &limit, &methods));
    })
}
fn main() {
    black_box(create as fn(_, _, _) -> _);
    black_box(std::ptr::drop_in_place::<Methods> as unsafe fn(_));
}

#[inline(always)]
fn prepare(service: &dyn Service, request: Request) -> Pending {
    Pending {
        service: service.clone_box(),
        request,
        done: false,
        response: None,
    }
}
