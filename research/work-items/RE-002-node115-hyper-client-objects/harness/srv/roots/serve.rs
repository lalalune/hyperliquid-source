//main: bb(serve as fn(_, _) -> _);
pub fn serve(a: SocketAddr, r: Router) -> BF<Result<(), hyper::Error>> { Box::pin(async move { axum::Server::bind(&a).serve(r.into_make_service_with_connect_info::<SocketAddr>()).await }) }
