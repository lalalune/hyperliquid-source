//main: bb(start as fn(_, _) -> _);
pub fn start(c: &mut Tls, uri: Uri) -> <Tls as Service<Uri>>::Future { c.call(uri) }
