use http::{header::HeaderName, HeaderMap, HeaderValue};
#[inline(never)]
fn fill(count: usize) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for index in 0..count {
        let name = HeaderName::from_bytes(format!("x-test-{index}").as_bytes()).unwrap();
        headers.insert(name, HeaderValue::from_static("value"));
    }
    headers
}
fn main() {
    std::hint::black_box(fill(std::hint::black_box(100)));
}
#[test]
fn growth() {
    for n in [0, 1, 6, 7, 12, 13, 24, 25, 48, 49, 100] {
        let map = fill(n);
        assert_eq!(map.len(), n);
        for i in 0..n {
            assert_eq!(map[format!("x-test-{i}")], "value");
        }
    }
}
