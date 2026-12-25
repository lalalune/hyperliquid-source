//main: bb(spawn as fn(_, _) -> _);
pub fn spawn(c: PC, r: Request<Body>) -> tokio::task::JoinHandle<Result<hyper::Response<Body>, hyper::Error>> { tokio::spawn(async move { c.request(r).await }) }
