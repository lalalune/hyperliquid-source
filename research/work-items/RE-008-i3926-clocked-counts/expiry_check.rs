// Cut the complete compact frame at every output byte, including UTF-8 splits.
#[test]
fn compact_expiry_limits() {
    use serde_json::ser::{format_pruned, Serializer};
    let mut queries = Vec::new();
    let mut total = 0;
    for i in [0, 1, u64::MAX] {
        let data = (
            Stamp(now()),
            ("quote\"control\tλ\n\\\0", u64::MAX, 0u64, &queries),
        );
        let want = serde_json::to_vec(&data).unwrap();
        assert_eq!(format_pruned(&data).unwrap().as_bytes(), want);
        for limit in 0..=want.len() {
            let mut out = Short(buffer(limit), limit);
            let result = Serializer::new(&mut out).frame_pruned(&data);
            assert_eq!(out.0, want[..limit]);
            if limit < want.len() {
                assert!(result.unwrap_err().is_io());
            } else {
                result.unwrap();
            }
        }
        total += want.len() + 1;
        queries.push(query(i, [i as u8; 32]));
    }
    println!("{total} full expiry output limits");
}

#[test]
fn compact_expiry_rejects_failed_fields() {
    struct Field(bool);
    impl Serialize for Field {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            if self.0 {
                return Err(serde::ser::Error::custom("stop here"));
            }
            serializer.serialize_str("valid")
        }
    }
    for pos in 0..3 {
        let pairs = vec![Field(pos == 1), Field(pos == 2)];
        let data = (Field(pos == 0), (PRUNED, 10u64, 8u64, &pairs));
        let mut ordinary = Vec::new();
        let mut projected = Vec::new();
        let want = serde_json::to_writer(&mut ordinary, &data).unwrap_err();
        let actual = serde_json::Serializer::new(&mut projected)
            .frame_pruned(&data)
            .unwrap_err();
        assert_eq!(actual.to_string(), want.to_string());
        assert_eq!(ordinary, projected);
        assert_eq!(
            serde_json::ser::format_pruned(&data)
                .unwrap_err()
                .to_string(),
            want.to_string()
        );
    }
}
