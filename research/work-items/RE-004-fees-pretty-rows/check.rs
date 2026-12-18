
// Runs only in the separately compiled fixture tests.
fn check_pretty(row: &impl Serialize, keys: [&str; 5], mask: u32) {
    let text = serde_json::to_string_pretty(row).unwrap();
    if mask == 0 {
        assert_eq!(text, "{}");
        return;
    }
    assert!(text.starts_with("{\n  \"") && text.ends_with("\n}"));
    let expected: Vec<_> = keys
        .into_iter()
        .enumerate()
        .filter_map(|(i, key)| (mask & (1 << i) != 0).then_some(key))
        .collect();
    let actual: Vec<_> = text
        .lines()
        .filter_map(|line| line.strip_prefix("  \""))
        .map(|line| line.split_once("\": ").unwrap().0)
        .collect();
    assert_eq!(actual, expected);
    let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed.as_object().unwrap().len(), expected.len());
    assert!(expected.iter().all(|&key| !parsed[key].is_null()));
}
