//main: bb(spawn as fn(_, _) -> _);
pub fn spawn(a: SocketAddr, r: Router) -> tokio::task::JoinHandle<Result<(), hyper::Error>> { tokio::spawn(async move { axum::Server::bind(&a).serve(r.into_make_service_with_connect_info::<SocketAddr>()).await }) }
