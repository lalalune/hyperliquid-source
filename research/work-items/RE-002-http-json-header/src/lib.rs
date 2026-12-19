use http::response::Builder;

pub fn json(builder: Builder) -> Builder {
    builder.header("Content-Type", "application/json")
}

pub fn field(builder: Builder, name: &str, value: &str) -> Builder {
    builder.header(name, value)
}

pub fn retain() {
    std::hint::black_box(Builder::header::<&str, &str> as *const ());
    std::hint::black_box(Builder::header::<&str, &[u8]> as *const ());
    std::hint::black_box(http::HeaderMap::<http::HeaderValue>::append::<&'static str> as *const ());
}

pub fn drops() {
    use std::{hint::black_box, ptr::drop_in_place};
    black_box(drop_in_place::<http::HeaderMap> as *const ());
    black_box(drop_in_place::<http::header::HeaderName> as *const ());
    black_box(drop_in_place::<http::HeaderValue> as *const ());
    black_box(drop_in_place::<http::Request<()>> as *const ());
}

pub fn requests(b: http::request::Builder, key: &str, value: &str) -> http::request::Builder {
    b.header(key, value)
}
pub fn extension(e: &mut http::Extensions, s: String) {
    e.insert(s);
}
