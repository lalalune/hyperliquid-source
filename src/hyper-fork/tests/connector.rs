//! Exercise the public Service path without a runtime, DNS lookup or socket.
use hyper::client::{connect::dns::Name, HttpConnector};
use hyper::service::Service;
use hyper::Uri;
use std::future::{ready, Future, Ready};
use std::io;
use std::net::SocketAddr;
use std::task::{Context, Poll, Waker};

#[derive(Clone)]
struct EmptyResolver {
    fail: bool,
}

impl Service<Name> for EmptyResolver {
    type Response = std::iter::Empty<SocketAddr>;
    type Error = io::Error;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        assert_eq!(name.as_str(), "example.invalid");
        ready(if self.fail {
            Err(io::Error::other("resolver stopped"))
        } else {
            Ok(std::iter::empty())
        })
    }
}

fn connector(fail: bool) -> HttpConnector<EmptyResolver> {
    HttpConnector::new_with_resolver(EmptyResolver { fail })
}

fn try_call(connector: &mut HttpConnector<EmptyResolver>, url: &'static str) -> String {
    let mut future = Box::pin(connector.call(Uri::from_static(url)));
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(Err(e)) => e.to_string(),
        _ => panic!("expected immediate validation, resolution or empty-list error"),
    }
}

const URL: &str = "http://example.invalid/orders?side=buy";

fn ambiguous(connector: &mut HttpConnector<EmptyResolver>) {
    let addr = SocketAddr::from(([192, 0, 2, 42], 8123));
    connector.set_url_to_socket_addr([("/orders".into(), addr), ("side=buy".into(), addr)].into());
}

#[test]
#[should_panic(expected = "two matching urls Some(\"/orders\") side=buy Some(")]
fn path_and_query_conflict_even_when_addresses_agree() {
    let mut c = connector(false);
    ambiguous(&mut c);
    try_call(&mut c, URL);
}

#[test]
fn resolution_failure_precedes_override_lookup() {
    let mut c = connector(true);
    ambiguous(&mut c);
    assert_eq!(try_call(&mut c, URL), "dns error: resolver stopped");
}

#[test]
fn scheme_check_precedes_resolution() {
    let mut c = connector(true);
    ambiguous(&mut c);
    assert_eq!(
        try_call(&mut c, "https://example.invalid/orders?side=buy"),
        "invalid URL, scheme is not http"
    );
}

#[test]
fn no_match_preserves_empty_dns_and_cloned_configuration() {
    let mut original = connector(false);
    let mut copy = original.clone();
    ambiguous(&mut copy);
    let expected = "tcp connect error: Network unreachable";
    assert_eq!(try_call(&mut original, URL), expected);
    copy.set_url_to_socket_addr([("ORDERS".into(), ([192, 0, 2, 3], 443).into())].into());
    assert_eq!(try_call(&mut copy, URL), expected);
    copy.set_url_to_socket_addr(Default::default());
    assert_eq!(try_call(&mut copy, URL), expected);
}
