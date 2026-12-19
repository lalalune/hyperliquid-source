use std::{
    cell::Cell,
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
};

use node115_base::time::NaiveDateTime;
use node_runtime::stream_msg::{VisorAbciState, VisorStatePublisher};

struct TempHome(PathBuf);

impl TempHome {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "node115_visor_tmp_cleanup_{tag}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn failed_post_write_step_removes_staging_temp_file() {
    let home = TempHome::new("post_write_fail");
    let now: NaiveDateTime = "2024-03-01T00:00:00".parse().unwrap();
    let target_parent = home.0.join("hyperliquid_data");
    let armed = Cell::new(false);
    let mut publisher = VisorStatePublisher::open(
        home.0.to_str().unwrap(),
        || now,
        || {
            // Once publish() has passed the initial ensure_dirs(&path), replace
            // hyperliquid_data/ with a regular file so fs::write(&tmp, ..) still
            // succeeds while the post-write ensure_dirs(&path) / mv step fails.
            if armed.get() && target_parent.is_dir() {
                fs::remove_dir_all(&target_parent).unwrap();
                fs::write(&target_parent, b"blocker").unwrap();
            }
            99
        },
    );
    armed.set(true);

    let state = VisorAbciState {
        hardfork_version: 1,
        initial_height: 1,
        height: 10,
        scheduled_freeze_height: None,
        consensus_time: now,
        wall_clock_time: now,
    };

    let result = catch_unwind(AssertUnwindSafe(|| {
        publisher.publish(&state);
    }));
    assert!(result.is_err(), "publish must fail when destination dir is blocked");

    let staging_dir = home.0.join("tmp/fu_write_string_to_file_tmp");
    let leftover: Vec<_> = fs::read_dir(&staging_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert!(
        leftover.is_empty(),
        "staging temp file must be removed on post-write error, found: {leftover:?}"
    );
}
