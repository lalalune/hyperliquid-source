fn make(m: std::collections::BTreeMap<String, std::net::SocketAddr>) -> hyper::client::HttpConnector {
    let mut connector = hyper::client::HttpConnector::new();
    connector.set_url_to_socket_addr(m);
    connector
}
