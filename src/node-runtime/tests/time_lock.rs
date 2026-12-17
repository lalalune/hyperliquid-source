use node_runtime::{
    Chain, PUBLISHER_VISOR_TIME_LOCK_DIR, VISOR_TIME_LOCK_DIR,
    time_lock::{TimeLockAlerter, VisorKind, time_lock_indices},
};
use std::{
    env, fs,
    os::unix::{ffi::OsStrExt, fs::symlink},
    path::PathBuf,
};

struct Fixture(PathBuf);

impl Fixture {
    fn new(test: &str) -> Self {
        let root = env::temp_dir().join(format!("time-lock-{test}-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn data(&self) -> PathBuf {
        self.0.join("hyperliquid_data")
    }

    fn run(&self, chain: Chain, tag: u8) -> (Vec<String>, Vec<TimeLockAlerter>) {
        let mut warnings = vec![];
        let mut launched = vec![];
        TimeLockAlerter::launch(
            self.0.to_str().unwrap(),
            chain,
            tag,
            |msg| warnings.push(msg),
            |name, task| {
                assert_eq!(task.chain, chain);
                match task.target {
                    VisorKind::HlVisor => {
                        assert!(launched.is_empty());
                        assert_eq!(name, "hl-visor time lock alerter");
                        assert_eq!(
                            task.target.staging_name(),
                            "visor_staging_NOT_READY_FOR_USE"
                        );
                    }
                    VisorKind::PublisherVisor => {
                        assert_eq!(launched.len(), 1);
                        assert_eq!(name, "publisher-visor time lock alerter");
                        assert_eq!(
                            task.target.staging_name(),
                            "validator-publisher/visor_staging_NOT_READY_FOR_USE"
                        );
                    }
                }
                launched.push(task);
            },
        );
        (warnings, launched)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn numeric_order_even_when_lexical_order_differs() {
    let tmp = Fixture::new("list");
    for name in [
        "+10.json",
        "0.json",
        "0010.json",
        "9.json",
        "10.json",
        "2.JSON",
        "3.json.bak",
        "18446744073709551615.json",
        "18446744073709551616.json",
        "+.json",
        "-6.json",
    ] {
        fs::write(tmp.0.join(name), b"unused").unwrap();
    }
    fs::write(tmp.0.join(std::ffi::OsStr::from_bytes(b"13\xff.json")), b"").unwrap();
    fs::create_dir(tmp.0.join("11.json")).unwrap();
    symlink("11.json", tmp.0.join("12.json")).unwrap();
    symlink("missing", tmp.0.join("8.json")).unwrap();
    assert_eq!(
        time_lock_indices(tmp.0.to_str().unwrap()).unwrap(),
        [0, 8, 9, 10, 10, 10, u64::MAX]
    );
}

#[test]
fn mainnet_default_and_boolean_override_have_distinct_whitespace_rules() {
    let tmp = Fixture::new("default");
    for chain in [Chain::Local, Chain::Sandbox, Chain::Testnet] {
        assert_eq!(tmp.run(chain, 0), (vec![], vec![]));
    }
    assert_eq!(tmp.run(Chain::Mainnet, 2), (vec![], vec![]));
    assert!(!tmp.data().exists());
    let (warnings, tasks) = tmp.run(Chain::Mainnet, 1);
    assert_eq!(tasks.len(), 2);
    assert_eq!(warnings.len(), 4);
    assert!(warnings[0].ends_with("no local time lock files @@ [target: HlVisor]"));
    assert!(warnings[3].ends_with("@@ [target: PublisherVisor]"));
    let switch = tmp.data().join("spawn_visor_time_lock_alerter");
    fs::write(&switch, b" \ttrue\n").unwrap();
    assert_eq!(tmp.run(Chain::Sandbox, 2).1.len(), 2);
    fs::write(&switch, b"false").unwrap();
    assert!(tmp.run(Chain::Mainnet, 0).1.is_empty());
    for invalid in ["true false", "null", "1", "\"false\"", "\u{2003}true"] {
        fs::write(&switch, invalid).unwrap();
        assert!(tmp.run(Chain::Sandbox, 0).1.is_empty());
        assert_eq!(tmp.run(Chain::Mainnet, 0).1.len(), 2);
    }
}

#[test]
fn the_latest_and_active_indices_fail_independently() {
    let tmp = Fixture::new("indices");
    let hl = tmp.data().join(VISOR_TIME_LOCK_DIR);
    let publisher = tmp.data().join(PUBLISHER_VISOR_TIME_LOCK_DIR);
    fs::create_dir_all(&hl).unwrap();
    fs::create_dir_all(&publisher).unwrap();
    fs::write(hl.join("+11.json"), b"").unwrap();
    fs::write(hl.join("9.json"), b"").unwrap();
    fs::write(hl.join("active"), b"18446744073709551616").unwrap();
    fs::write(
        publisher.join("active"),
        "\u{3000}+18446744073709551615\u{a0}",
    )
    .unwrap();
    let (warnings, tasks) = tmp.run(Chain::Mainnet, 0);
    assert_eq!(warnings.len(), 2);
    assert!(warnings[0].starts_with("could not initialize active index, starting at zero: "));
    assert!(warnings[1].ends_with("no local time lock files @@ [target: PublisherVisor]"));
    assert_eq!(
        tasks
            .iter()
            .map(|t| (t.last_index, t.active_index))
            .collect::<Vec<_>>(),
        [(11, 0), (0, u64::MAX)]
    );
}

#[test]
fn retries_directory_preparation_before_reading_active() {
    let tmp = Fixture::new("failure");
    fs::create_dir(tmp.data()).unwrap();
    fs::write(tmp.data().join(VISOR_TIME_LOCK_DIR), b"occupied").unwrap();
    let (warnings, tasks) = tmp.run(Chain::Mainnet, 0);
    assert_eq!(tasks.len(), 2);
    assert_eq!(warnings.len(), 6);
    assert!(warnings[0].starts_with("could not create directory "));
    assert!(warnings[2].starts_with("could not create directory "));
    assert_eq!((tasks[0].last_index, tasks[0].active_index), (0, 0));
    assert!(tmp.data().join(PUBLISHER_VISOR_TIME_LOCK_DIR).is_dir());
}

#[test]
fn display_uses_the_formatter_width_and_precision() {
    assert_eq!(format!("{:>12.5}", VisorKind::HlVisor), "       hl-vi");
    assert_eq!(format!("{:.9}", VisorKind::PublisherVisor), "publisher");
}
