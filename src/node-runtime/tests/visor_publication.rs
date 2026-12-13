use node_runtime::stream_msg::{VisorAbciState, VisorStatePublisher};
use node115_base::time::NaiveDateTime;
use std::{
    cell::Cell,
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
};

struct Home(PathBuf);
impl Home {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("node115 visor {name} {}", std::process::id()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
    fn read(&self, suffix: &str) -> String {
        fs::read_to_string(self.0.join(suffix)).unwrap()
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn time(s: &str) -> NaiveDateTime {
    s.parse().unwrap()
}
fn state() -> VisorAbciState {
    VisorAbciState {
        hardfork_version: 17,
        initial_height: 4,
        height: u64::MAX,
        scheduled_freeze_height: None,
        consensus_time: time("2016-12-31T23:59:60.999999999"),
        wall_clock_time: time("2017-01-01T00:00:00.123456"),
    }
}
const SNAPSHOT: &str = "hyperliquid_data/visor_abci_state.json";
const PRETTY: &str = r#"{
  "hardfork_version": 17,
  "initial_height": 4,
  "height": 18446744073709551615,
  "scheduled_freeze_height": null,
  "consensus_time": "2016-12-31T23:59:60.999999999",
  "wall_clock_time": "2017-01-01T00:00:00.123456"
}"#;
const COMPACT: &str = r#"{"hardfork_version":17,"initial_height":4,"height":18446744073709551615,"scheduled_freeze_height":null,"consensus_time":"2016-12-31T23:59:60.999999999","wall_clock_time":"2017-01-01T00:00:00.123456"}"#;

#[test]
fn rolling_snapshot_precedes_independent_hourly_publication() {
    let home = Home::new("rotate");
    let before = time("2024-02-29T23:59:59.999999999");
    let after = time("2024-03-01T00:00:00");
    let times = [
        before, before, before, before, after, after, after, after, before,
    ];
    let n = Cell::new(0);
    let mut publisher = VisorStatePublisher::open(
        home.path(),
        || {
            let i = n.get();
            if i == 4 {
                assert_eq!(home.read(SNAPSHOT), PRETTY);
            }
            n.set(i + 1);
            times[i]
        },
        || 42,
    );
    let mut value = state();
    assert_eq!(publisher.publish(&value), after);
    value.scheduled_freeze_height = Some(0);
    assert_eq!(publisher.publish(&value), after);
    assert_eq!(home.read(SNAPSHOT), PRETTY.replace("null", "0"));
    value.scheduled_freeze_height = Some(u64::MAX);
    assert_eq!(publisher.publish(&value), before);
    assert_eq!(n.get(), 9);
    drop(publisher);
    assert_eq!(
        home.read(SNAPSHOT),
        PRETTY.replace("null", &u64::MAX.to_string())
    );
    assert_eq!(
        home.read("data/visor_abci_states/hourly/20240301/0"),
        format!(
            "[\"{after:?}\",{COMPACT}]\n[\"{after:?}\",{}]\n",
            COMPACT.replace("null", "0")
        )
    );
    assert_eq!(
        home.read("data/visor_abci_states/hourly/20240229/23"),
        format!(
            "[\"{before:?}\",{}]\n",
            COMPACT.replace("null", &u64::MAX.to_string())
        )
    );
    assert_eq!(
        fs::read_dir(home.0.join("tmp/fu_write_string_to_file_tmp"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn snapshot_preparation_error_prevents_history_and_wait() {
    let home = Home::new("prepare");
    fs::write(home.0.join("hyperliquid_data"), b"blocked").unwrap();
    let n = Cell::new(0);
    let mut publisher = VisorStatePublisher::open(
        home.path(),
        || {
            n.set(n.get() + 1);
            time("2024-01-02T03:04:05")
        },
        || unreachable!(),
    );
    let mut requests = Vec::new();
    let result = catch_unwind(AssertUnwindSafe(|| {
        publisher.run(|key| {
            requests.push(key.to_owned());
            state()
        })
    }));
    assert!(result.is_err());
    assert_eq!(requests, ["get_visor_state"]);
    assert_eq!(n.get(), 3);
    assert_eq!(home.read("hyperliquid_data"), "blocked");
    drop(publisher);
    assert_eq!(home.read("data/visor_abci_states/hourly/20240102/3"), "");
    assert!(!home.0.join("tmp").exists());
}

#[test]
fn temporary_write_error_preserves_previous_snapshot() {
    let home = Home::new("staging");
    let mut publisher =
        VisorStatePublisher::open(home.path(), || time("2024-01-02T03:04:05"), || 11);
    publisher.publish(&state());
    fs::create_dir(
        home.0
            .join("tmp/fu_write_string_to_file_tmp/2024-01-02_03:04:05_11"),
    )
    .unwrap();
    let mut changed = state();
    changed.height = 1;
    assert!(catch_unwind(AssertUnwindSafe(|| publisher.publish(&changed))).is_err());
    assert_eq!(home.read(SNAPSHOT), PRETTY);
    drop(publisher);
    assert_eq!(
        home.read("data/visor_abci_states/hourly/20240102/3")
            .lines()
            .count(),
        1
    );
}
