use small_map::SmallMap;

fn read(text: &str) -> Result<SmallMap<u64, String>, String> {
    serde_json::from_str(text).map_err(|e| e.to_string())
}

fn pairs(map: SmallMap<u64, String>) -> (bool, Vec<(u64, String)>) {
    match map {
        SmallMap::Small(v) => (false, v.into_iter().collect()),
        SmallMap::Large(m) => (true, m.into_iter().collect()),
    }
}

#[test]
fn objects_and_tuple_lists_agree() {
    let want = (false, vec![(1, "a".into()), (2, "b".into())]);
    assert_eq!(pairs(read(r#"{"2":"b","1":"a"}"#).unwrap()), want);
    assert_eq!(pairs(read(r#"[[2,"b"],[1,"a"]]"#).unwrap()), want);
    assert_eq!(pairs(read("[]").unwrap()), (false, vec![]));
}

#[test]
fn duplicate_keys_and_other_values_are_errors() {
    for text in [r#"{"1":"a","1":"a"}"#, r#"[[1,"a"],[2,"b"],[1,"c"]]"#] {
        assert!(read(text).err().unwrap().starts_with("duplicate key"));
    }
    for text in ["7", "\"x\"", "null", "true"] {
        assert!(read(text).err().unwrap().contains("expected a map or a sequence of tuples"));
    }
}

#[test]
fn more_than_64_entries_become_a_tree() {
    for n in [64, 65] {
        let list: Vec<_> = (0..n).rev().map(|i| (i, i.to_string())).collect();
        let (large, got) = pairs(read(&serde_json::to_string(&list).unwrap()).unwrap());
        assert_eq!(large, n > 64);
        assert!(got.iter().map(|p| p.0).eq(0..n));
    }
}
