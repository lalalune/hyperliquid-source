//! JsonRejection to Response helper of the info server (#115 0x2f07400): the status from JsonRejection::status and
//! the body from its Display, both read from a moved copy, then the (StatusCode, String) response.
//! The function name is not known. It sits in a library crate because #115 calls it through the GOT from the
//! info request handler (call at 0x2e3f34e), so from another crate.
use axum::extract::rejection::JsonRejection;
use axum::response::{IntoResponse, Response};
#[cfg(not(feature = "bare"))]
use axum::{body::Body, extract::ConnectInfo, handler::Handler, http::{HeaderMap, Request}, Json};
#[cfg(not(feature = "bare"))]
use std::{convert::Infallible, net::SocketAddr};
#[cfg(not(feature = "bare"))]
use tower::{util::BoxCloneService, ServiceExt};

#[inline(never)]
pub fn rejection_response(r: JsonRejection) -> Response {
    #[cfg(feature = "direct")]
    return (r.status(), r.to_string()).into_response();
    #[cfg(not(feature = "direct"))]
    {
        let (status, body) = {
            let r = r;
            (r.status(), r.to_string())
        };
        (status, body).into_response()
    }
}

/// Company code: an info-style route whose handler extracts Json<String>, so the crate also instantiates the
/// JsonRejection paths of the axum extractor (layout of the real handler unknown).
#[cfg(not(feature = "bare"))]
pub fn route() -> BoxCloneService<Request<Body>, Response, Infallible> {
    let service = |_: ConnectInfo<SocketAddr>, _: HeaderMap, _: Json<String>| async move {
        std::future::pending::<()>().await;
    };
    boxed(service.with_state(()))
}

#[cfg(not(feature = "bare"))]
#[inline(never)]
fn boxed<S>(service: S) -> BoxCloneService<Request<Body>, Response, Infallible>
where
    S: tower::Service<Request<Body>, Response = Response, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    BoxCloneService::new(service.map_response(IntoResponse::into_response))
}
