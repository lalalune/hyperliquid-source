use node115_db::db_home::DbHome;
use std::{fs, io, path::PathBuf};

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn keep_one_hundred_splits_aliases_before_retry_and_recheck() {
    let root = std::env::temp_dir().join(format!("checkpoint-large-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let tree = Tree(root);
    let home = DbHome::new(&tree.0).unwrap();
    let outer = home.checkpoint_subdir();
    // 99 higher rows. One slot remains for the two spellings of 3.
    for height in (0..=101).chain([u64::MAX]) {
        let path = outer.join(height.to_string());
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("CHECKPOINT_COMPLETE"), []).unwrap();
    }
    for alias in ["+3", "02", "+2", "00"] {
        fs::create_dir(outer.join(alias)).unwrap();
    }
    fs::create_dir(outer.join("102")).unwrap(); // no completion marker
    let mut visits = Vec::new();
    let mut waits = Vec::new();
    home.prune_checkpoints_with(
        100,
        |path| {
            let name = path.file_name().unwrap().to_str().unwrap();
            visits.push(name.to_owned());
            match name {
                "3" => Err(io::Error::other("busy")),
                "2" => fs::rename(path, outer.join("removed")),
                "1" | "0" => Ok(()),
                _ => panic!("unexpected candidate {name}"),
            }
        },
        |delay| waits.push(delay.as_millis()),
    )
    .unwrap();
    assert_eq!(visits, ["3", "3", "3", "3", "2", "1", "0", "0"]);
    assert_eq!(waits, [1, 50, 1000]);
}
