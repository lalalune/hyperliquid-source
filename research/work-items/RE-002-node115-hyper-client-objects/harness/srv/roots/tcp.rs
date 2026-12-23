//main: bb(tcp as fn(_, _) -> _);
pub fn tcp(l: std::net::TcpListener, r: Router) -> BF<Result<(), hyper::Error>> { Box::pin(async move { axum::Server::from_tcp(l).unwrap().serve(r.into_make_service_with_connect_info::<SocketAddr>()).await }) }
