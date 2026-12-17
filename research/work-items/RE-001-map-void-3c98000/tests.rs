use pairs::Void;
use small_map::SmallMap;

fn check<T: serde::de::DeserializeOwned>() {
    for input in ["[]", "{}", " [ ] ", "\n{ }"] {
        let parsed = serde_json::from_str::<SmallMap<Void, T>>(input);
        assert!(matches!(parsed, Ok(SmallMap::Small(pairs)) if pairs.is_empty()));
    }
    for input in [r#"{"x":null}"#, r#"[["x",null]]"#, r#"{"x":[0,0,0,0,0,0,0,0,0]}"#,
                  r#"[["x",[0,0,0,0,0,0,0,0,0]]]"#] {
        let error = serde_json::from_str::<SmallMap<Void, T>>(input).err().unwrap();
        assert!(error.is_data() && error.to_string().contains("unknown variant"));
    }
    for input in ["[", "[]x", "{", "{,}", "[[]]", "null", "1"] {
        assert!(serde_json::from_str::<SmallMap<Void, T>>(input).is_err());
    }
}

#[test]
fn empty_only() {
    assert_eq!(std::mem::size_of::<(Void, ())>(), 0);
    assert_eq!(std::mem::size_of::<(Void, [u64; 9])>(), 72);
    check::<()>();
    check::<[u64; 9]>();
}
