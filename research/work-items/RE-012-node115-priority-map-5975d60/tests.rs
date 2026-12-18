use pairs::Key;
use small_map::SmallMap;
use std::net::Ipv4Addr;

type Map = SmallMap<Key, usize>;

fn parse(input: &str) -> serde_json::Result<Map> {
    serde_json::from_str(input)
}

#[test]
fn accepts_both_empty_forms() {
    for s in ["[]", "{}"] {
        assert!(matches!(parse(s), Ok(Map::Small(rows)) if rows.is_empty()));
    }
}

#[test]
fn tagged_pairs_and_index_bounds() {
    let s = r#"[[{"Ip":"192.0.2.2"},18446744073709551615],[{"Ip":"192.0.2.1"},0]]"#;
    let Map::Small(rows) = parse(s).unwrap() else { panic!() };
    assert!(rows[0] == (Key::Ip(Ipv4Addr::new(192, 0, 2, 1)), 0));
    assert!(rows[1] == (Key::Ip(Ipv4Addr::new(192, 0, 2, 2)), usize::MAX));
}

#[test]
fn invalid_pair_key_or_index() {
    for s in [
        r#"{"192.0.2.1":0}"#, r#"{"Ip":1}"#, r#"[["192.0.2.1",0]]"#,
        r#"[[{"Ip":"192.0.2.1"}]]"#, r#"[[{"Ip":"192.0.2.1"},0,1]]"#,
        r#"[[{"Ip":"192.0.2.1"},18446744073709551616]]"#,
        r#"[[{"Ip":"192.0.2.1"},-1]]"#, r#"[[{"Ip":"::1"},0]]"#,
        r#"[[{"ip":"192.0.2.1"},0]]"#,
    ] {
        assert!(parse(s).is_err(), "{s}");
    }
}

#[test]
fn duplicate_keys_after_sort() {
    let s = r#"[[{"Ip":"192.0.2.1"},3],[{"Ip":"192.0.2.2"},0],[{"Ip":"192.0.2.1"},5]]"#;
    assert!(parse(s).err().unwrap().to_string().contains("duplicate key"));
}

#[test]
fn growth_and_representation() {
    for n in [1, 4, 5, 63, 64, 65] {
        let entries = (1..=n).rev().map(|i| format!(r#"[{{"Ip":"192.0.2.{i}"}},{i}]"#))
            .collect::<Vec<_>>().join(",");
        match parse(&format!("[{entries}]")).unwrap() {
            Map::Small(rows) => {
                assert!(n <= 64);
                assert_eq!(rows.len(), n);
                assert_eq!(rows.front().unwrap().1, 1);
            }
            Map::Large(rows) => {
                assert_eq!(n, 65);
                assert_eq!(rows.len(), n);
            }
        }
    }
}
