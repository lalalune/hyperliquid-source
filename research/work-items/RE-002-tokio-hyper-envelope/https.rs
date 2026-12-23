#![forbid(unsafe_code)]
pub fn retain() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let client = hyper::Client::builder().build::<_, hyper::Body>(hyper_tls::HttpsConnector::new());
        let req = hyper::Request::post(std::hint::black_box("https://localhost/")).body(hyper::Body::empty()).unwrap();
        let _ = std::hint::black_box(client.request(req).await);
    });
}
