//main: bb(upg as fn(_) -> _);
pub fn upg(r: hyper::Response<Body>) -> BF<Result<hyper::upgrade::Upgraded, hyper::Error>> { Box::pin(hyper::upgrade::on(r)) }
