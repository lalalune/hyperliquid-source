use node115_base::listing::numeric_paths;
use std::collections::BTreeSet;

#[test]
fn strips_both_ends_and_preserves_repeated_numeric_values() {
    let paths = [
        "λ/+2.json",
        "λ/10.json",
        "λ/02.json",
        "λ/2.json",
        "λ/0.json",
        "λ/18446744073709551615.json",
        "λ/18446744073709551616.json",
        "λ/-1.json",
        "λ/2.JSON",
        "λ/2.json.bak",
        "λ/ 2.json",
        "λ/3 .json",
        "λ/２.json",
        "λ/+.json",
        "λ/.json",
        "λ//5.json",
        "λ/4/5.json",
        "λ2/3.json",
        "/λ/4.json",
        "λ",
    ]
    .map(String::from);
    assert_eq!(
        numeric_paths(BTreeSet::from(paths), "λ", Some(".json")),
        [
            "λ/0.json",
            "λ/2.json",
            "λ/2.json",
            "λ/2.json",
            "λ/10.json",
            "λ/18446744073709551615.json"
        ]
    );
}

#[test]
fn empty_base_still_requires_slash_and_large_lists_sort_numerically() {
    for len in [0, 1, 2, 20, 21, 100] {
        let expected: Vec<_> = (0..len).map(|n| format!("/{n}")).collect();
        let mut paths = BTreeSet::from(["0".into(), "/".into(), "/1.json".into()]);
        paths.extend(expected.iter().cloned());
        for suffix in [None, Some("")] {
            assert_eq!(numeric_paths(paths.clone(), "", suffix), expected);
        }
    }
}

#[test]
#[should_panic(expected = "!base_dir.ends_with('/')")]
fn trailing_slash_fails_even_for_an_empty_listing() {
    let _ = numeric_paths(BTreeSet::new(), "root/", None);
}
