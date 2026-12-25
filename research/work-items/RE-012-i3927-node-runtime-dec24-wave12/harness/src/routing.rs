//! Shape of `MethodRouter` as in the MIT-licensed axum 0.6 source: eight endpoints, a fallback, an allow header.
use std::hint::black_box;
/// A route is one boxed service.
pub struct Route(pub Box<dyn Service + Send>);
pub trait Service {
    fn call(&mut self) -> u64;
}
pub trait ErasedIntoRoute<S> {
    fn into_route(self: Box<Self>, state: S) -> Route;
    fn clone_box(&self) -> Box<dyn ErasedIntoRoute<S> + Send>;
}
pub trait Handler<S>: Clone + Send + 'static {
    fn run(&self, s: &S) -> u64;
}
pub struct MakeErasedHandler<H, S> {
    pub into_route: fn(H, S) -> Route,
    pub handler: H,
}
impl<H: Handler<S>, S: Send + 'static> ErasedIntoRoute<S> for MakeErasedHandler<H, S> {
    fn into_route(self: Box<Self>, state: S) -> Route {
        (self.into_route)(self.handler, state)
    }
    fn clone_box(&self) -> Box<dyn ErasedIntoRoute<S> + Send> {
        Box::new(MakeErasedHandler {
            handler: self.handler.clone(),
            into_route: self.into_route,
        })
    }
}
pub struct BoxedIntoRoute<S>(pub Box<dyn ErasedIntoRoute<S> + Send>);
impl<S: Send + 'static> BoxedIntoRoute<S> {
    #[inline]
    fn from_handler<H: Handler<S>>(handler: H) -> Self {
        Self(Box::new(MakeErasedHandler {
            handler,
            into_route: |h, s| Route(Box::new(Run(h, s))),
        }))
    }
}
pub enum MethodEndpoint<S> {
    None,
    Route(Route),
    BoxedHandler(BoxedIntoRoute<S>),
}
pub enum Fallback<S> {
    Default(Route),
    Service(Route),
    BoxedHandler(BoxedIntoRoute<S>),
}
/// Shape of `bytes::BytesMut`: one non-null pointer and three words.
pub struct Buffer {
    ptr: std::ptr::NonNull<u8>,
    len: usize,
    cap: usize,
    data: *mut u8,
}
unsafe impl Send for Buffer {}
impl Drop for Buffer {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self);
    }
}
pub enum AllowHeader {
    None,
    Skip,
    Bytes(Buffer),
}
pub struct MethodRouter<S> {
    pub get: MethodEndpoint<S>,
    pub head: MethodEndpoint<S>,
    pub delete: MethodEndpoint<S>,
    pub options: MethodEndpoint<S>,
    pub patch: MethodEndpoint<S>,
    pub post: MethodEndpoint<S>,
    pub put: MethodEndpoint<S>,
    pub trace: MethodEndpoint<S>,
    pub fallback: Fallback<S>,
    pub allow_header: AllowHeader,
}
#[inline]
pub fn post<H: Handler<S>, S: Send + 'static>(handler: H) -> MethodRouter<S> {
    MethodRouter::new().on(handler)
}
struct NotAllowed;
impl Service for NotAllowed {
    fn call(&mut self) -> u64 {
        black_box(405)
    }
}
struct Run<H, S>(H, S);
impl<H: Handler<S>, S: Send> Service for Run<H, S> {
    fn call(&mut self) -> u64 {
        self.0.run(&self.1)
    }
}
impl<S: Send + 'static> MethodRouter<S> {
    pub fn new() -> Self {
        Self {
            get: MethodEndpoint::None,
            head: MethodEndpoint::None,
            delete: MethodEndpoint::None,
            options: MethodEndpoint::None,
            patch: MethodEndpoint::None,
            post: MethodEndpoint::None,
            put: MethodEndpoint::None,
            trace: MethodEndpoint::None,
            allow_header: AllowHeader::None,
            fallback: Fallback::Default(Route(Box::new(NotAllowed))),
        }
    }
    #[inline]
    pub fn on<H: Handler<S>>(self, handler: H) -> Self {
        self.on_endpoint(MethodEndpoint::BoxedHandler(BoxedIntoRoute::from_handler(handler)))
    }
    #[inline(never)]
    fn on_endpoint(mut self, endpoint: MethodEndpoint<S>) -> Self {
        if black_box(false) {
            panic!()
        }
        self.post = endpoint;
        self
    }
}
