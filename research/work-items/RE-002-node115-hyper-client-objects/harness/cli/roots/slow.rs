//main: bb(slow as fn(_, _) -> _);
pub fn slow(c: HC, r: Request<Body>) -> BF<Result<Result<hyper::Response<Body>, hyper::Error>, tokio::time::error::Elapsed>> { Box::pin(async move { tokio::time::timeout(std::time::Duration::from_secs(5), c.request(r)).await }) }
