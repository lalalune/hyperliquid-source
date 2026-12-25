//! Numeric path cases at the parser, suffix, rendering and ordering boundaries.
#![forbid(unsafe_code)]
use paths::numeric_paths;
use std::collections::BTreeSet;

fn scan(names: &[&str], suffix: Option<&str>) -> Vec<String> {
    let paths = names.iter().map(|s| s.to_string()).collect();
    numeric_paths(paths, "c", suffix)
}

#[test]
fn provider_retains_distinct_spellings_as_canonical_duplicates() {
    let paths = scan(
        &["c/+1", "c/01", "c/01", "c/1", "c/-0", "c/+", "c/-", "c/0"],
        None,
    );
    assert_eq!(paths, ["c/0", "c/1", "c/1", "c/1"]);
}

#[test]
fn signed_width_and_long_digit_loop() {
    let paths = scan(
        &[
            "c/9999999999999999",
            "c/10000000000000000",
            "c/+18446744073709551615",
            "c/18446744073709551616",
            "c/000000000000000000000000000000001",
            "c/9223372036854775808",
            "c/1844674407370955161x",
        ],
        None,
    );
    assert_eq!(
        paths,
        [
            "c/1",
            "c/9999999999999999",
            "c/10000000000000000",
            "c/9223372036854775808",
            "c/18446744073709551615",
        ]
    );
}

#[test]
fn path_comparison_is_literal_before_unsigned_parsing() {
    let paths = scan(
        &[
            "c/＋1.json",
            "c/１２.json",
            "c/.json",
            "c/ 1.json",
            "c/1.JSON",
            "c//1.json",
            "c/./1.json",
            "c/1.json/",
            "c/1.json.json",
            "c/++2.json",
            "c/+2.json",
            "cc/3.json",
            "c/01.json",
            "c/1\u{0}.json",
        ],
        Some(".json"),
    );
    assert_eq!(paths, ["c/1.json", "c/2.json"]);
    assert!(scan(&["c", "c/", "c/1"], Some("c/1")).is_empty());
}

#[test]
fn parser_sort_cutoff() {
    for n in [0, 1, 2, 20, 21, 22, 127] {
        let paths: BTreeSet<_> = (0..n).map(|i| format!("c/{i}")).collect();
        let expected: Vec<_> = (0..n).map(|i| format!("c/{i}")).collect();
        assert_eq!(numeric_paths(paths, "c", None), expected);
    }
}

#[test]
#[should_panic(expected = "!base_dir.ends_with('/')")]
fn trailing_slash_fails_before_reading_entries() {
    let _ = numeric_paths(BTreeSet::new(), "c/", None);
}
