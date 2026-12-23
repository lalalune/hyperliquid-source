//main: bb(onebody as fn(_) -> _);
pub fn onebody(b: Body) -> BF<Result<hyper::body::Bytes, hyper::Error>> { Box::pin(hyper::body::to_bytes(b)) }
