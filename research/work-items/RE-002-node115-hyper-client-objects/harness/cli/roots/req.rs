//main: bb(req as fn(_, _) -> _);
pub fn req(c: &HC, r: Request<Body>) -> hyper::client::ResponseFuture { c.request(r) }
