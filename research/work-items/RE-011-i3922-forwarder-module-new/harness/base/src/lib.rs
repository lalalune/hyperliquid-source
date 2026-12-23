//! base HttpClient, copied unchanged from research/work-items/RE-009-node115-http-client-new/harness/src/lib.rs
//! (constructor matched against node 115 0x15a02d0 there). MIT.
use hyper::client::HttpConnector;
use hyper::{Body, Client};
use hyper_tls::HttpsConnector;

pub struct HttpClient {
    pub client: Client<HttpsConnector<HttpConnector>, Body>,
    pub timeout_secs: f64,
    pub enabled: bool,
}

impl HttpClient {
    pub fn new(retry: bool) -> Self {
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        let tls = native_tls::TlsConnector::new().unwrap();
        let mut https = HttpsConnector::from((http, tls.into()));
        https.https_only(false);
        let client = Client::builder()
            .pool_idle_timeout(None)
            .retry_canceled_requests(retry)
            .set_host(true)
            .build(https);
        HttpClient { client, timeout_secs: 10.0, enabled: true }
    }
}

/// Other users of the same helpers (as elsewhere in the node) keep them out of line.
pub fn other_connector() -> (HttpConnector, native_tls::Result<native_tls::TlsConnector>) {
    let mut http = HttpConnector::new();
    http.set_nodelay(true);
    http.enforce_http(false);
    (http, native_tls::TlsConnector::builder().danger_accept_invalid_certs(true).build())
}
pub fn other_client(https: HttpsConnector<HttpConnector>) -> Client<HttpsConnector<HttpConnector>, Body> {
    Client::builder().pool_max_idle_per_host(4).build(https)
}
