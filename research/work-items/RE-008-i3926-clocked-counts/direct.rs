// Exercise the actual compact frame separately from the generic inner tuple.
#[test]
fn compact_frame_limits() {
    use serde_json::ser::{format_sizes, Serializer};
    let key = Key([0xf8; 32]);
    let other = Key([0; 32]);
    let t = Stamp(now());
    let mut total = 0;
    for pairs in [vec![], vec![(&key, &t)], vec![(&key, &t), (&other, &t)]] {
        let mut names = counts([u64::MAX, pairs.len() as u64, 0, 1 << 32, 20, 1]);
        names[2].0 = "λ\"test\\\0";
        let fields = ("prefix\t\n", names, pairs);
        let data = (Stamp(now()), &fields);
        let want = serde_json::to_vec(&data).unwrap();
        assert_eq!(format_sizes(&data).unwrap().as_bytes(), want);
        for limit in 0..=want.len() {
            let mut out = Short(buffer(limit), limit);
            let result = Serializer::new(&mut out).frame_sizes(&data);
            assert_eq!(out.0, want[..limit]);
            if limit < want.len() {
                assert!(result.unwrap_err().is_io());
            } else {
                result.unwrap();
            }
        }
        total += want.len() + 1;
    }
    println!("{total} full frame output limits");
}

#[test]
fn compact_frame_rejects_failed_fields() {
    struct Field(bool);
    impl Serialize for Field {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            if self.0 {
                return Err(serde::ser::Error::custom("stop here"));
            }
            serializer.serialize_str("valid")
        }
    }
    for pos in 0..5 {
        let a = Field(pos == 0);
        let entries: [Field; 4] = std::array::from_fn(|i| Field(pos == i + 1));
        let pairs = vec![(&entries[0], &entries[1]), (&entries[2], &entries[3])];
        let inner = (LABEL, counts([0, 2, 9, 10, 100, 1000]), pairs);
        let data = (a, &inner);
        let mut ordinary = Vec::new();
        let mut projected = Vec::new();
        let want = serde_json::to_writer(&mut ordinary, &data).unwrap_err();
        let actual = serde_json::Serializer::new(&mut projected)
            .frame_sizes(&data)
            .unwrap_err();
        assert_eq!(actual.to_string(), want.to_string());
        assert_eq!(ordinary, projected);
        assert_eq!(
            serde_json::ser::format_sizes(&data)
                .unwrap_err()
                .to_string(),
            want.to_string()
        );
    }
}
