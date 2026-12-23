use node115_bulk_path_tree::PathTree;

#[test]
fn every_rank_including_promoted_separators_can_win() {
    for n in [0, 1, 11, 12, 13, 143, 144, 145] {
        for rank in 0..=n {
            let mut paths: Vec<_> = (0..n).map(|i| format!("{i:03}.lz4")).collect();
            // rank == n leaves the entire tree compressed.
            let expected = paths.get_mut(rank).map(|path| {
                path.truncate(3);
                (path.clone(), path.as_ptr())
            });
            let found = PathTree::from_sorted(paths)
                .unwrap()
                .into_last_uncompressed();
            assert_eq!(
                found.as_ref().map(|s| (s.clone(), s.as_ptr())),
                expected,
                "count {n}, rank {rank}"
            );
        }
    }
}

#[test]
fn exact_suffix_and_first_survivor() {
    for (key, selected) in [
        ("", true),
        ("lz4", true),
        (".lz4", false),
        ("é.lz4", false),
        ("a.LZ4", true),
        ("a.lz4x", true),
    ] {
        let tree = PathTree::from_sorted(vec![key.to_owned()]).unwrap();
        assert_eq!(
            tree.into_last_uncompressed().as_deref(),
            selected.then_some(key)
        );
    }
    let paths = vec![String::from("10"), "2".into(), "2".into(), "9.lz4".into()];
    let retained = paths[2].as_ptr();
    let found = PathTree::from_sorted(paths)
        .unwrap()
        .into_last_uncompressed()
        .unwrap();
    assert_eq!(found, "2");
    assert_eq!(found.as_ptr(), retained);
}
