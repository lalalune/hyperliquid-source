//main: bb(get as fn(_, _) -> _);
pub fn get(c: &HC, u: Uri) -> hyper::client::ResponseFuture { c.get(u) }
