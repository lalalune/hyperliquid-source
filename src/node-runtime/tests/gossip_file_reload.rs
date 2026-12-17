#![cfg(unix)]

use std::fs::{self, File};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use node_runtime::{Chain, GossipConfigInner, GossipConfigReloader, NodeError};

#[test]
fn gossip_file_reload_gates_the_parser_and_preserves_the_last_success() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("hl-gossip-{}-{nonce}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("override_gossip_config.json");
    let file = File::create_new(&path).unwrap();
    let link = dir.join("settings");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let set_mtime = |s, ns| {
        file.set_modified(UNIX_EPOCH + Duration::new(s, ns))
            .unwrap()
    };

    let initial =
        GossipConfigInner::default_for_chain(Chain::Local, vec![[127, 0, 0, 1].into()]).unwrap();
    let mut loader = GossipConfigReloader::new(initial.clone(), [0; 3]).unwrap();
    set_mtime(86_399, 1);
    assert!(
        loader
            .try_reload_from_path(&link, |seen| {
                assert_eq!(seen, link);
                Ok(initial.clone())
            })
            .unwrap()
    );
    // Packed dates obtained from the pinned #115 constructor and its flag table.
    assert_eq!(loader.cached_stamp(), [0xf6401a, 86_399, 0]);

    for (seconds, nanos) in [(86_399, 999_999_999), (86_398, 0)] {
        set_mtime(seconds, nanos);
        assert!(
            !loader
                .try_reload_from_path(&link, |_| panic!("parsed a stale file"))
                .unwrap()
        );
    }

    set_mtime(86_400, 0);
    let parse_error = NodeError::Config("synthetic parse failure".into());
    assert_eq!(
        loader.try_reload_from_path(&link, |_| Err(parse_error.clone())),
        Err(parse_error)
    );
    let mut invalid = initial.clone();
    invalid.root_node_ips.clear();
    assert!(loader.try_reload_from_path(&link, |_| Ok(invalid)).is_err());
    assert_eq!(loader.cached_stamp(), [0xf6401a, 86_399, 0]);
    assert_eq!(loader.current(), &initial);

    let mut replacement = initial;
    replacement.n_gossip_peers = Some(9);
    assert!(
        loader
            .try_reload_from_path(&link, |_| Ok(replacement.clone()))
            .unwrap()
    );
    assert_eq!(loader.current(), &replacement);
    assert_eq!(loader.cached_stamp(), [0xf6402a, 0, 0]);
    fs::remove_file(&path).unwrap();
    assert!(
        loader
            .try_reload_from_path(&link, |_| panic!("parsed a missing file"))
            .is_err()
    );
    assert_eq!(loader.cached_stamp(), [0xf6402a, 0, 0]);
    fs::remove_dir_all(dir).unwrap();
}
