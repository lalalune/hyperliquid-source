use std::{future::Future, pin::Pin};
use hyper::{Body, Client, Request};
type Output = Result<hyper::Response<Body>, hyper::Error>;
pub fn exchange(r: Request<Body>) -> Pin<Box<dyn Future<Output=Output> + Send>> {
    let c = Client::builder().build(hyper_tls::HttpsConnector::new());
    Box::pin(c.request(r))
}
