use node115_bulk_path_tree::{HeightError, Listing, PathTree, replica_end_height};
use std::cell::Cell;

fn paths(n: usize) -> PathTree {
    PathTree::from_sorted((0..n).map(|i| format!("{i:04}")).collect()).unwrap()
}

#[test]
fn every_success_mask_and_tree_boundary() {
    for n in [
        0, 1, 2, 3, 4, 5, 6, 11, 12, 13, 17, 23, 24, 143, 144, 145, 1729,
    ] {
        for mask in 0..32 {
            let mut visited = Vec::new();
            let mut root = Some(paths(n));
            let result = replica_end_height(
                "root",
                |kind, path| match (kind, path) {
                    (Listing::Directories, "root") => Ok(root.take().unwrap()),
                    (Listing::Directories, dir) => {
                        visited.push(dir.to_owned());
                        Ok(PathTree::from_sorted(vec![format!("{dir}/date")]).unwrap())
                    }
                    (Listing::NonDirectories, date) => Ok(PathTree::from_sorted(vec![
                        format!("{date}/block"),
                        format!("{date}/later.lz4"),
                    ])
                    .unwrap()),
                },
                |path| {
                    let index = path
                        .strip_suffix("/date/block")
                        .unwrap()
                        .parse::<usize>()
                        .unwrap();
                    let rank = n - 1 - index;
                    if mask & (1 << rank) == 0 {
                        Err(())
                    } else {
                        Ok([0, 1 << 63, 17, u64::MAX, 1][rank])
                    }
                },
            );
            let expected = (n.saturating_sub(5)..n)
                .rev()
                .map(|i| format!("{i:04}"))
                .collect::<Vec<_>>();
            assert_eq!(visited, expected);
            let enabled = mask & ((1 << n.min(5)) - 1);
            let answer = if enabled & 8 != 0 {
                Ok(u64::MAX)
            } else if enabled & 2 != 0 {
                Ok(1 << 63)
            } else if enabled & 4 != 0 {
                Ok(17)
            } else if enabled & 16 != 0 {
                Ok(1)
            } else if enabled & 1 != 0 {
                Ok(0)
            } else {
                Err(HeightError::NoHeight)
            };
            assert_eq!(result, answer);
        }
    }
}

#[test]
fn root_error_returns_directly() {
    assert_eq!(
        replica_end_height("root", |_, _| Err(23), |_| unreachable!()),
        Err(HeightError::Open(23))
    );
}

#[test]
fn failures_remain_live_and_spend_an_attempt_each() {
    struct Failure<'a>(&'a Cell<usize>);
    impl Drop for Failure<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    let drops = Cell::new(0);
    let result = replica_end_height(
        "root",
        |kind, path| {
            assert_eq!(drops.get(), 0);
            match (kind, path) {
                (Listing::Directories, "root") => Ok(paths(6)),
                (Listing::Directories, "0005") => Err(Failure(&drops)),
                (Listing::Directories, "0004") => Ok(paths(0)),
                (Listing::Directories, "0003" | "0002" | "0001") => {
                    Ok(PathTree::from_sorted(vec![format!("{path}/d")]).unwrap())
                }
                (Listing::NonDirectories, "0003/d") => Err(Failure(&drops)),
                (Listing::NonDirectories, "0002/d") => {
                    Ok(PathTree::from_sorted(vec!["a.lz4".into()]).unwrap())
                }
                (Listing::NonDirectories, "0001/d") => Ok(paths(1)),
                _ => panic!("unexpected {kind:?} {path}"),
            }
        },
        |_| {
            assert_eq!(drops.get(), 0);
            Err(Failure(&drops))
        },
    );
    assert!(matches!(result, Err(HeightError::NoHeight)));
    assert_eq!(drops.get(), 3);
}
