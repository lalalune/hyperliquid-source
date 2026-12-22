#[cfg(not(feature = "bare"))]
use axum::response::IntoResponse;
use axum::{
    body::Body,
    extract::ConnectInfo,
    handler::Handler,
    http::{HeaderMap, Request},
    response::Response,
    Json,
};
use std::{convert::Infallible, net::SocketAddr, sync::Arc};
use tower::util::BoxCloneService;
#[cfg(not(feature = "bare"))]
use tower::ServiceExt;

use route_state::{Owner, Shared};
#[derive(Clone)]
pub struct InfoHandler {
    #[cfg(not(feature = "reversed"))]
    pub chain: bool,
    pub shared: Shared,
    #[cfg(feature = "reversed")]
    pub chain: bool,
}

pub fn route(
    owner: Arc<Owner>,
    handler: InfoHandler,
) -> BoxCloneService<Request<Body>, Response, Infallible> {
    let service = move |_: ConnectInfo<SocketAddr>, _: HeaderMap, _: Json<String>| {
        let h = handler.clone();
        let o = owner.clone();
        async move {
            // Layout control only. The request processing state is unknown.
            #[cfg(not(feature = "small"))]
            {
                const WORDS: usize = if cfg!(feature = "neighbor") { 136 } else { 135 };
                let state = std::hint::black_box([0u64; WORDS]);
                std::future::pending::<()>().await;
                std::hint::black_box(state);
            }
            std::hint::black_box((h, o));
        }
    };
    boxed(service.with_state(()))
}

pub fn release(shared: Shared) {
    drop(shared)
}

#[cfg(feature = "local")]
mod route_state {
    include!("state/lib.rs");
}

#[inline(never)]
fn boxed<S>(service: S) -> BoxCloneService<Request<Body>, Response, Infallible>
where
    S: tower::Service<Request<Body>, Response = Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    #[cfg(not(feature = "bare"))]
    let service = service.map_response(IntoResponse::into_response);
    BoxCloneService::new(service)
}
