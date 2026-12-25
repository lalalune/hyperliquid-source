//main: bb(reqp as fn(_, _) -> _);
pub fn reqp(c: &PC, r: Request<Body>) -> hyper::client::ResponseFuture { c.request(r) }
