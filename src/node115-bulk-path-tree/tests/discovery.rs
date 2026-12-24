use node115_bulk_path_tree::{Listing, LookupError, PathTree, replica_file};

fn tree(names: &[&str]) -> PathTree {
    PathTree::from_sorted(names.iter().map(|s| s.to_string()).collect()).unwrap()
}

#[test]
fn stages_stop_without_looking_in_an_earlier_directory() {
    use LookupError::*;
    for (first, second, expected, calls) in [
        (Err(17), Ok(tree(&[])), Open(17), 1),
        (Ok(tree(&[])), Ok(tree(&[])), NoDirectory, 1),
        (Ok(tree(&["10", "2"])), Err(19), Open(19), 2),
        (Ok(tree(&["10", "2"])), Ok(tree(&[])), NoFile, 2),
        (
            Ok(tree(&["10", "2"])),
            Ok(tree(&[".lz4", "x.lz4"])),
            NoFile,
            2,
        ),
    ] {
        let mut stages = [first, second].into_iter();
        let mut seen = Vec::new();
        let result = replica_file("root", |kind, path| {
            seen.push((kind, path.to_owned()));
            stages.next().unwrap()
        });
        assert_eq!(result, Err(expected));
        assert_eq!(
            seen,
            [
                (Listing::Directories, "root".into()),
                (Listing::NonDirectories, "2".into())
            ][..calls]
        );
    }
}

#[test]
fn right_edge_then_reverse_skip_moves_the_original_path() {
    for size in [1, 11, 12, 144, 145, 1729] {
        for name in ["", "a", ".LZ4", "a.lz4.", "é"] {
            let dirs = (0..size).map(|i| format!("dir/{i:04}")).collect();
            let mut dirs = Some(PathTree::from_sorted(dirs).unwrap());
            let chosen = name.to_owned();
            let ptr = chosen.as_ptr();
            let files = std::iter::once(chosen)
                .chain((0..size).map(|i| format!("Ω{i:04}.lz4")))
                .collect();
            let mut files = Some(PathTree::from_sorted(files).unwrap());
            let result = replica_file("root", |kind, path| match kind {
                Listing::Directories => Ok::<_, ()>(dirs.take().unwrap()),
                Listing::NonDirectories => {
                    assert_eq!(path, format!("dir/{:04}", size - 1));
                    Ok(files.take().unwrap())
                }
            })
            .unwrap();
            assert_eq!(result, name);
            assert_eq!(result.as_ptr(), ptr);
        }
    }
}
