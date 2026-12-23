//! Native TLS is constructed once per client. No sockets, DNS or handshakes.
use hyper::service::Service;
use hyper::Uri;
use hyper_tls::HttpsConnector;
use std::future::{ready, Future, Ready};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tokio::net::TcpStream;

struct Stop(Arc<AtomicUsize>);

impl Service<Uri> for Stop {
    type Response = TcpStream;
    type Error = io::Error;
    type Future = Ready<io::Result<TcpStream>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: Uri) -> Self::Future {
        self.0.fetch_add(1, Ordering::SeqCst);
        ready(Err(io::Error::other("stopped before the transport")))
    }
}

#[test]
fn https_only_dispatch() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut client = HttpsConnector::new_with_connector(Stop(calls.clone()));
    for (force, uri, expected_calls) in [
        (true, "http://example.invalid/", 0),
        (true, "/relative", 0),
        (true, "https://example.invalid/", 1),
        (false, "http://example.invalid/", 1),
        (false, "/relative", 1),
    ] {
        client.https_only(force);
        calls.store(0, Ordering::SeqCst);
        let mut future = Box::pin(client.call(Uri::from_static(uri)));
        let mut cx = Context::from_waker(Waker::noop());
        let error = match future.as_mut().poll(&mut cx) {
            Poll::Ready(Err(error)) => error,
            _ => panic!("expected an immediate error"),
        };
        assert_eq!(calls.load(Ordering::SeqCst), expected_calls);
        assert_eq!(
            error.to_string(),
            if expected_calls == 0 {
                "https required but URI was not https"
            } else {
                "stopped before the transport"
            }
        );
    }
}
