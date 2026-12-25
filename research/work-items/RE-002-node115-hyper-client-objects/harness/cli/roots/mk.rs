//main: bb(mk as fn() -> _);
pub fn mk() -> HC { Client::builder().build(hyper_tls::HttpsConnector::new()) }
