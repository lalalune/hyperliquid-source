// RE-001 #3914. Exercise the independently built Rust readers only.
#![forbid(unsafe_code)]

fn values(x: hyp::Hyperliquidity) -> (u64, u64) {
    let guard = x.ensure_order_bucket_guard.0;
    (guard.last_bucket, guard.bucket_millis.get())
}

fn named(guard: Option<u8>) -> Vec<u8> {
    let mut body = vec![if guard.is_some() { 0x82 } else { 0x81 }, 0xad];
    body.extend(b"spot_to_range");
    body.push(0x90);
    if let Some(period) = guard {
        body.push(0xb9);
        body.extend(b"ensure_order_bucket_guard");
        body.extend([0x92, 7, period]);
    }
    body
}

fn main() {
    let default = (10_512_000, 3_000);
    let supplied = (7, 11);
    for (json, mp, expected) in [
        ("[[]]", vec![0x91, 0x90], default),
        (r#"{"spot_to_range":[]}"#, named(None), default),
        ("[[],[7,11]]", vec![0x92, 0x90, 0x92, 7, 11], supplied),
        (
            r#"{"spot_to_range":[],"ensure_order_bucket_guard":[7,11]}"#,
            named(Some(11)),
            supplied,
        ),
    ] {
        assert_eq!(values(hyp::json(json).unwrap()), expected);
        assert_eq!(values(hyp::read(&mp).unwrap()), expected);
    }

    let mut truncated = named(Some(11));
    truncated.pop();
    let mut duplicate = named(Some(11));
    duplicate[0] = 0x83;
    duplicate.extend_from_within(16..);
    for (json, mp) in [
        ("[]", vec![0x90]),
        ("{}", vec![0x80]),
        ("[[],null]", vec![0x92, 0x90, 0xc0]),
        ("[[],[7,0]]", vec![0x92, 0x90, 0x92, 7, 0]),
        (
            r#"{"spot_to_range":[],"ensure_order_bucket_guard":[7,0]}"#,
            named(Some(0)),
        ),
        ("[[],[7,", truncated),
        (
            r#"{"spot_to_range":[],"ensure_order_bucket_guard":[7,11],"ensure_order_bucket_guard":[7,11]}"#,
            duplicate,
        ),
    ] {
        assert!(hyp::json(json).is_err());
        assert!(hyp::read(&mp).is_err());
    }
    println!("JSON and MessagePack map and sequence forms, 8 accepted and 14 rejected");
}
