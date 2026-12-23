//main: bb(bytes as fn(_) -> _);
pub fn bytes(b: Body) -> BF<Result<hyper::body::Bytes, hyper::Error>> { Box::pin(hyper::body::to_bytes(b)) }
