use chrono::{NaiveDateTime, TimeDelta};
use node_runtime::{
    Chain, VISOR_TIME_LOCK_DIR,
    time_lock::{TimeLockAlerter, TimeLockIo, VerifiedCandidate, VisorKind, VisorTimeLock},
};
use node115_nested_certificate_decision::keccak::keccak256;
use std::{env, fs, path::PathBuf, time::Duration};

fn time() -> NaiveDateTime {
    "2026-07-05T12:34:56.123456789".parse().unwrap()
}

struct Fixture {
    root: PathBuf,
    events: Vec<String>,
    latest: u64,
    fail: Option<&'static str>,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root = env::temp_dir().join(format!("time-lock-monitor-{name}-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let f = Fixture {
            root,
            events: vec![],
            latest: 0,
            fail: None,
        };
        fs::create_dir_all(f.dir()).unwrap();
        f
    }

    fn dir(&self) -> PathBuf {
        self.root.join("hyperliquid_data").join(VISOR_TIME_LOCK_DIR)
    }

    fn write(&self, index: u64, time: NaiveDateTime, social: bool, quorum: bool) {
        let record = VisorTimeLock {
            binary_hash: keccak256(b"sample"),
            seen_time: time,
            socially_verified: social,
            quorum_verified: quorum,
        };
        fs::write(
            self.dir().join(format!("{index}.json")),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap()
    }

    fn poll(&mut self, task: &mut TimeLockAlerter) {
        self.events.clear();
        task.poll(self.root.clone().to_str().unwrap(), None, self, time);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn task() -> TimeLockAlerter {
    TimeLockAlerter {
        last_index: 0,
        active_index: 0,
        chain: Chain::Mainnet,
        target: VisorKind::HlVisor,
    }
}

impl TimeLockIo for Fixture {
    fn latest_index(&mut self, chain: Chain, staging: &str) -> Result<u64, String> {
        assert_eq!(chain, Chain::Mainnet);
        assert_eq!(staging, "visor_staging_NOT_READY_FOR_USE");
        self.events.push("latest".into());
        Ok(self.latest)
    }
    fn verify_candidate(
        &mut self,
        _: Chain,
        _: &str,
        index: u64,
        previous_index: u64,
    ) -> Result<VerifiedCandidate, String> {
        self.events
            .push(format!("verify {index} after {previous_index}"));
        Ok(VerifiedCandidate {
            binary_hash: keccak256(b"sample"),
            quorum_verified: index == 1,
        })
    }
    fn discard_candidate(&mut self) {
        self.events.push("discard".into());
    }
    fn active_binary(&mut self, url: &str, dest: &str) -> Result<Vec<u8>, String> {
        assert_eq!(url, "https://binaries.hyperliquid.xyz/Mainnet/hl-visor");
        assert_eq!(dest, "/tmp/hl-visor-monitoring");
        self.events.push("fetch".into());
        Ok(b"sample".to_vec())
    }
    fn save(&mut self, path: &str, text: &str) -> Result<(), String> {
        let name = path.rsplit('/').next().unwrap();
        self.events.push(format!("save {name}"));
        if self.fail == Some(name) {
            return Err("write error".into());
        }
        fs::write(path, text).map_err(|e| e.to_string())
    }
    fn warn(&mut self, msg: String) {
        self.events.push(msg);
    }
    fn log_verified(&mut self, ts: &str, msg: String) {
        assert_eq!(ts, "2026-07-05T12:34:56.123Z");
        self.events.push(msg);
    }
}

#[test]
fn candidate_failure_stops_the_range_but_the_next_pass_retries() {
    let mut f = Fixture::new("retry");
    let mut task = task();
    f.latest = 3;
    f.fail = Some("2.json");
    f.poll(&mut task);
    assert_eq!((task.last_index, task.active_index), (1, 1));
    assert_eq!(
        &f.events[..6],
        [
            "latest",
            "verify 1 after 0",
            "save 1.json",
            "discard",
            "verify 2 after 1",
            "save 2.json"
        ]
    );
    assert!(f.events[6].contains("could not save"));
    assert_eq!(&f.events[7..9], ["discard", "fetch"]);
    assert!(!f.dir().join("3.json").exists());
    let saved = fs::read_to_string(f.dir().join("1.json")).unwrap();
    assert!(saved.starts_with(
        "{\n  \"seen_time\": \"2026-07-05T12:34:56.123456789\",\n  \"binary_hash\": \"0x"
    ));
    assert!(saved.ends_with("\"socially_verified\": false,\n  \"quorum_verified\": true\n}"));
    f.fail = None;
    f.poll(&mut task);
    assert_eq!((task.last_index, task.active_index), (3, 1));
    assert_eq!(
        &f.events[1..7],
        [
            "verify 2 after 1",
            "save 2.json",
            "discard",
            "verify 3 after 2",
            "save 3.json",
            "discard"
        ]
    );
    assert!(
        f.events
            .last()
            .unwrap()
            .contains("visor index to error: {2: ")
    );
    assert!(f.events.last().unwrap().contains(", 3: "));
    assert_eq!(fs::read(f.dir().join("active")).unwrap(), b"1");
}

#[test]
fn first_match_is_final_and_the_deadline_is_inclusive() {
    let mut f = Fixture::new("deadline");
    let mut task = task();
    let boundary = time() - TimeDelta::days(3);
    f.write(11, time(), false, true);
    f.write(2, boundary + TimeDelta::nanoseconds(1), true, false);
    f.poll(&mut task);
    assert_eq!(task.active_index, 0);
    assert!(f.events[2].contains("bad time lock for 0x"));
    assert!(f.events[2].contains("…"));
    assert_eq!(f.events.len(), 3);
    f.write(2, boundary, false, false);
    f.poll(&mut task);
    assert!(f.events[2].contains("active binary not socially verified"));
    assert!(f.events[3].contains("[URGENT RELEASES TO VERIFY]"));
    f.write(2, boundary, true, false);
    f.fail = Some("active");
    f.poll(&mut task);
    assert!(f.events[2].starts_with("successfully verified"));
    assert!(f.events[4].contains("[active_index: 0] @ [new_active_index: 2]"));
    assert_eq!(task.active_index, 0);
    f.fail = None;
    f.poll(&mut task);
    assert_eq!(task.active_index, 2);
    f.write(1, time(), false, false);
    fs::write(f.dir().join("2.json"), "{").unwrap();
    f.poll(&mut task);
    assert_eq!(task.active_index, 11);
    assert!(f.events[2].contains("could not parse"));
    let alert = f.events.last().unwrap();
    assert!(alert.contains("{1: \"Not socially verified."));
    assert!(alert.contains("2: \"could not load file:"));
}

#[test]
fn legacy_records_accept_shorter_field_lists_but_require_social() {
    let prefix = "0ABc".repeat(16);
    let old = format!(r#"["2026-07-05T12:34:56","{prefix}",true]"#);
    let lock: VisorTimeLock = serde_json::from_str(&old).unwrap();
    assert_eq!(&lock.binary_hash[..2], [10, 188]);
    assert!(!lock.quorum_verified && lock.socially_verified);
    let text = format!(
        r#"{{"binary_hash":"0x{prefix}","seen_time":"2026-07-05T12:34:56","socially_verified":false}}"#
    );
    assert!(
        !serde_json::from_str::<VisorTimeLock>(&text)
            .unwrap()
            .quorum_verified
    );
    let whitespace = text.replace("0ABc", "0A B");
    let lock: VisorTimeLock = serde_json::from_str(&whitespace).unwrap();
    assert_eq!(&lock.binary_hash[..3], [0x0a, 0xb0, 0xab]);
    assert_eq!(lock.binary_hash[24..], [0; 8]);
    for bad in [
        text.replace("0x", "0X"),
        text.replace("0x0", "0x"),
        text.replace("Bc", "Bg"),
        text.replace("false", "0"),
        text.replace("socially_verified", "quorum_verified"),
        text.replace("false", "false,\"quorum_verified\":null"),
        format!("{text}[]"),
    ] {
        assert!(serde_json::from_str::<VisorTimeLock>(&bad).is_err());
    }
}

#[test]
fn maximum_index_is_rechecked_and_worker_sleeps_after_the_scan() {
    let mut f = Fixture::new("max");
    let task = TimeLockAlerter {
        last_index: u64::MAX,
        ..task()
    };
    f.latest = u64::MAX;
    let mut delays = vec![];
    let root = f.root.clone();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        task.run(root.to_str().unwrap(), None, &mut f, time, |d| {
            delays.push(d);
            if delays.len() == 2 {
                panic!("test stop")
            }
        })
    }));
    assert_eq!(delays, [Duration::from_secs(600); 2]);
    assert_eq!(
        f.events.iter().filter(|s| s.starts_with("verify ")).count(),
        2
    );
    assert!(
        f.events
            .last()
            .unwrap()
            .contains("[URGENT RELEASES TO VERIFY]")
    );
}
