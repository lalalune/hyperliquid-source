//! MIT. Four suspension points in the HTTP request adapter.
type Boxed<T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send>>;
use http::request::Parts;
use hyper::body::Incoming;
#[allow(dead_code)]
struct Body(Incoming, u64);
type Req = http::Request<Body>;
fn extract<T>(p: &mut Parts, s: &()) -> Boxed<T> {
    black_box((p, s));
    Box::pin(async { Err(String::new()) })
}
fn into_body(req: Req, s: &()) -> Boxed<Vec<u8>> {
    black_box((req, s));
    Box::pin(async { Err(String::new()) })
}
struct Peer(SocketAddr);
impl Drop for Peer {
    fn drop(&mut self) {}
}
impl Peer {
    fn addr(self) -> SocketAddr {
        self.0
    }
}
fn outer(req: Req, state: (), service: Service) -> impl Future<Output = ()> {
    async move {
        let (mut parts, body) = req.into_parts();
        let state = &state;
        let peer = match extract::<Peer>(&mut parts, state).await {
            Ok(v) => v,
            Err(e) => return drop(e),
        };
        let headers = match extract::<HeaderMap>(&mut parts, state).await {
            Ok(v) => v,
            Err(e) => return drop(e),
        };
        let req = Req::from_parts(parts, body);
        let bytes = match into_body(req, state).await {
            Ok(v) => v,
            Err(e) => return drop(e),
        };
        route(bytes, headers, peer.addr(), service).await
    }
}
fn retained(req: Req, s: Service) {
    keep(outer(req, (), s));
}
