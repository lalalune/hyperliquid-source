use node115_bulk_path_tree::{Listing, PathTree, replica_end_height};
fn main() {
    for n in [0usize, 1, 2, 3, 4, 5, 6, 12, 144, 1729] {
        for mask in 0..32 {
            let mut seen = Vec::new();
            let result = replica_end_height(
                "root",
                |kind, path| {
                    let paths = match (kind, path) {
                        (Listing::Directories, "root") => {
                            (0..n).map(|i| format!("{i:04}")).collect()
                        }
                        (Listing::Directories, name) => vec![format!("{name}/date")],
                        (Listing::NonDirectories, dir) => {
                            vec![format!("{dir}/a"), format!("{dir}/z.lz4")]
                        }
                    };
                    Ok(PathTree::from_sorted(paths).unwrap())
                },
                |file| {
                    let i = file
                        .strip_suffix("/date/a")
                        .unwrap()
                        .parse::<usize>()
                        .unwrap();
                    seen.push(i.to_string());
                    if mask & (1 << (n - 1 - i)) == 0 {
                        Err(())
                    } else {
                        Ok((i as u64).wrapping_mul(0x9e3779b97f4a7c15))
                    }
                },
            );
            println!(
                "{n} {mask} [{}] {}",
                seen.join(","),
                result.map_or("none".into(), |v| v.to_string())
            );
        }
    }
}
