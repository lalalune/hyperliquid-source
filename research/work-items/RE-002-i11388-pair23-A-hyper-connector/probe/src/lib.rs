//! Force code generation for the actual connector without running any service.
use hyper::{client::HttpConnector, service::Service, Uri};
use std::{collections::BTreeMap, net::SocketAddr};

#[no_mangle]
pub fn build(map: BTreeMap<String, SocketAddr>) -> HttpConnector {
    let mut http = HttpConnector::new();
    http.set_url_to_socket_addr(map);
    http
}

#[no_mangle]
pub fn start(c: &mut HttpConnector, uri: Uri) -> <HttpConnector as Service<Uri>>::Future {
    c.call(uri)
}
