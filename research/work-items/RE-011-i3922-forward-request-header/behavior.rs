// Offline controls for the independently built request. No transport.
#[test]
fn two_spellings_append_two_values() {
    let extra = [("Content-Type", "application/json")];
    let req = request_headers(Builder::new(), &extra).body(()).unwrap();
    assert_eq!(req.method(), http::Method::POST);
    let values = req.headers().get_all("content-type");
    let values: Vec<_> = values.iter().map(|v| v.as_bytes()).collect();
    assert_eq!(values, [b"application/json", b"application/json"]);
    let single = request_headers(Builder::new(), &[]).body(()).unwrap();
    assert_eq!(single.headers().get_all("Content-Type").iter().count(), 1);
}

#[test]
fn value_validation_and_sticky_error() {
    for good in ["", "a\tb", "é"] {
        let req = request_headers(Builder::new(), &[("X-Test", good)]).body(()).unwrap();
        assert_eq!(req.headers()["x-test"].as_bytes(), good.as_bytes());
    }
    for (key, value) in [("X-Test", "a\rb"), ("X-Test", "\n"), ("X-Test", "\x7f"), ("Bad Name", "x")] {
        let builder = request_headers(Builder::new(), &[(key, value), ("X-Good", "ok")]);
        assert!(builder.body(()).is_err());
    }
}
