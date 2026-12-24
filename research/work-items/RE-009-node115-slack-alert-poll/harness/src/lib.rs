//! Probe for node 115 0x15a0890 (base slack_alert poll) on top of the 0x15a02d0 HttpClient model. MIT.
use hyper::client::HttpConnector;
use hyper::{Body, Client};
use hyper_tls::HttpsConnector;
pub mod lu;
pub mod build_mode;
pub mod slack_alert;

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

#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> std::time::Duration {
    std::time::Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let bounded = if !micros.is_finite() {
            0.0
        } else if micros < 0.0 || micros > u64::MAX as f64 {
            micros.clamp(0.0, u64::MAX as f64)
        } else {
            micros
        };
        std::time::Duration::from_micros(bounded as u64)
    })
}
