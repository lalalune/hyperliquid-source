// Independent test harness, compiled without the link driver and file writer.
use std::collections::{BTreeMap, VecDeque};

fn row(key: &str) -> (String, WriterDelay) {
    (key.into(), WriterDelay { count: 1, total_seconds: 0.25, max_seconds: 0.25 })
}

#[test]
fn empty_and_escaped_pair() {
    let mut ring = VecDeque::new();
    assert_eq!(serde_json::to_string(&DelayReport(L1Map::Small(ring))).unwrap(), "[]");
    ring = VecDeque::from([row("a\n\"")]);
    assert_eq!(
        serde_json::to_string(&DelayReport(L1Map::Small(ring))).unwrap(),
        r#"[["a\n\"",{"n":1,"total":0.25,"max":0.25}]]"#
    );
}

#[test]
fn wrap_and_tree() {
    let mut ring = VecDeque::with_capacity(4);
    for i in 0..4 {
        ring.push_back(row(&i.to_string()));
    }
    ring.pop_front();
    ring.push_back(row("4"));
    assert!(!ring.as_slices().1.is_empty());
    let json = serde_json::to_value(DelayReport(L1Map::Small(ring))).unwrap();
    assert_eq!(json.as_array().unwrap().len(), 4);
    for i in 0..4 {
        assert_eq!(json[i][0], (i + 1).to_string());
    }
    let tree: BTreeMap<_, _> = (0..65).rev().map(|i| row(&format!("{i:02}"))).collect();
    let json = serde_json::to_value(DelayReport(L1Map::Large(tree))).unwrap();
    assert_eq!(json.as_array().unwrap().len(), 65);
    for i in 0..65 {
        assert_eq!(json[i][0], format!("{i:02}"));
        assert_eq!(json[i][1]["n"], 1);
    }
}
