//main: bb(make as fn(_) -> _);
fn make(m: std::collections::BTreeMap<String, std::net::SocketAddr>) -> HttpConnector { let mut c = HttpConnector::new(); c.set_url_to_socket_addr(m); c }
