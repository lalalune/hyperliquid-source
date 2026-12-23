//main: bb(tryb as fn(_, _) -> _);
pub fn tryb(a: SocketAddr, r: Router) -> BF<Result<(), String>> { Box::pin(async move { axum::Server::try_bind(&a).map_err(|e| e.to_string())?.serve(r.into_make_service_with_connect_info::<SocketAddr>()).await.map_err(|e| e.to_string()) }) }
