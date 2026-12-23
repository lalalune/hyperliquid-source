//main: bb(fetch as fn(_, _) -> _);
pub fn fetch(c: HC, r: Request<Body>) -> BF<Result<hyper::body::Bytes, hyper::Error>> { Box::pin(async move { let x = c.request(r).await?; hyper::body::to_bytes(x.into_body()).await }) }
