//main: bb(plain as fn(_, _) -> _);
pub fn plain(a: SocketAddr, r: Router) -> BF<Result<(), hyper::Error>> { Box::pin(async move { axum::Server::bind(&a).serve(r.into_make_service()).await }) }
