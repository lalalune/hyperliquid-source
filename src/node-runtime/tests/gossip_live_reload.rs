//! RE-012. #115 0x57d25e0, 0x57d2f80 and 0x5a62925.
#![cfg(unix)]

use node_runtime::{
    Chain, ConnectionRegistry, FirewallIps, GossipConfigReloader, GossipPeerPolicy, NodeError,
    OVERRIDE_GOSSIP_CONFIG_FILENAME, PeerRejectReason, gossip_config::GossipStartup,
};
use node115_base::time::NaiveDateTime;
use std::{
    fs::{self, File},
    net::Ipv4Addr,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, UNIX_EPOCH},
};

const INITIAL: &str =
    r#"{"root_node_ips":[{"Ip":"192.0.2.1"}],"chain":"Mainnet","try_new_peers":true}"#;
const REPLACEMENT: &str = r#"{"root_node_ips":[{"Ip":"192.0.2.2"}],"chain":"Mainnet","try_new_peers":false,"reserved_peer_ips":["192.0.2.12"],"n_gossip_peers":9}"#;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "gossip-override-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        let fixture = Self(path);
        fixture.write(INITIAL, 100, 0);
        fixture
    }

    fn write(&self, text: &str, secs: u64, nanos: u32) {
        let path = self.0.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
        fs::write(&path, text).unwrap();
        File::open(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::new(secs, nanos))
            .unwrap();
    }

    fn load(&self) -> GossipConfigReloader {
        let GossipStartup::Override(tracker) =
            GossipStartup::resolve(&self.0, Chain::Mainnet, None).unwrap()
        else {
            panic!("regular file must select the tracker")
        };
        tracker
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn utc(tail: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(&format!("2026-01-01 00:00:{tail}"), "%Y-%m-%d %H:%M:%S%.f")
        .unwrap()
}

#[test]
fn wall_clock_check_precedes_independent_file_time_comparison() {
    let f = Fixture::new();
    let mut loader = f.load();
    let initial = loader.current().clone();
    // Metadata projects the nanos away. Still a check, even with no update.
    f.write(REPLACEMENT, 100, 999_999_999);
    assert!(!loader.poll_override_at(utc("01")));
    f.write(REPLACEMENT, 101, 0);
    for time in ["00", "01", "05.999999999", "06"] {
        assert!(!loader.poll_override_at(utc(time)));
        assert_eq!(loader.current(), &initial);
    }
    assert!(loader.poll_override_at(utc("06.000000001")));
    assert_eq!(loader.current().n_gossip_peers, Some(9));
    assert_eq!(loader.cached_stamp()[1..], [101, 0]);
    f.write(INITIAL, 102, 0);
    assert!(!loader.poll_override_at(utc("11.000000001")));
    assert!(loader.poll_override_at(utc("11.000000002")));
    assert_eq!(loader.current(), &initial);
}

#[test]
fn failure_preserves_payload_stamp_and_error_until_newer_success() {
    let f = Fixture::new();
    let mut loader = f.load();
    let initial = loader.current().clone();
    let stamp = loader.cached_stamp();
    f.write("bad", 101, 0);
    assert!(!loader.poll_override_at(utc("00")));
    let err = loader.last_load_error().cloned().unwrap();
    assert!(matches!(err, NodeError::InvalidConfigFln { .. }));
    fs::remove_file(f.0.join(OVERRIDE_GOSSIP_CONFIG_FILENAME)).unwrap();
    assert!(!loader.poll_override_at(utc("06")));
    assert_eq!(loader.last_load_error(), Some(&err));
    f.write(REPLACEMENT, 101, 0);
    assert!(!loader.poll_override_at(utc("11")));
    f.write("[]", 100, 0);
    assert!(!loader.poll_override_at(utc("12")));
    assert_eq!(loader.last_load_error(), Some(&err));
    f.write("[]", 101, 0);
    assert!(!loader.poll_override_at(utc("18")));
    assert_ne!(loader.last_load_error().unwrap(), &err);
    assert_eq!(loader.cached_stamp(), stamp);
    assert_eq!(loader.current(), &initial);
    // Repair the rejected version without advancing its file timestamp.
    f.write(REPLACEMENT, 101, 0);
    assert!(!loader.poll_override_at(utc("23")));
    assert!(loader.poll_override_at(utc("24")));
    assert!(loader.last_load_error().is_none());
    assert_eq!(loader.cached_stamp()[1], 101);
}

#[test]
fn successful_replacement_does_not_repeat_run_entry_checks() {
    let f = Fixture::new();
    let mut loader = f.load();
    f.write(
        r#"{"root_node_ips":[],"try_new_peers":false,"chain":"Sandbox"}"#,
        101,
        0,
    );
    assert!(loader.poll_override_at(utc("00")));
    assert!(loader.current().root_node_ips.is_empty());
    assert_eq!(loader.current().chain, Chain::Sandbox);
    assert!(GossipStartup::resolve(&f.0, Chain::Sandbox, None).is_err());
    f.write(REPLACEMENT, 102, 0);
    let near_max = NaiveDateTime::MAX - Duration::from_secs(1);
    assert!(loader.poll_override_at(near_max));
    f.write(INITIAL, 103, 0);
    assert!(!loader.poll_override_at(NaiveDateTime::MAX));
}

#[test]
fn admission_reloads_only_after_eligibility_and_keeps_the_last_good_limit() {
    let f = Fixture::new();
    let mut reg = ConnectionRegistry::new(true, Duration::from_secs(60));
    let peer = |n| Ipv4Addr::new(192, 0, 2, n);
    for n in 1..=8 {
        reg.admit_connection(peer(n), true, true, Duration::ZERO, Instant::now())
            .unwrap();
    }
    reg.set_gossip_startup(GossipStartup::Override(f.load()));
    f.write("broken", 101, 0);
    let restricted = GossipPeerPolicy::Restricted {
        chain: Chain::Mainnet,
        firewall_validators: &FirewallIps::default(),
        sentries: &Default::default(),
    };
    assert_eq!(
        reg.maybe_reject_peer_reason(peer(9), restricted, None),
        Some(PeerRejectReason::NotValidatorOrSentry)
    );
    assert!(reg.last_gossip_load_error().is_none());
    // First eligible call observes the replacement immediately.
    f.write(REPLACEMENT, 101, 0);
    reg.admit_connection(peer(9), true, true, Duration::ZERO, Instant::now())
        .unwrap();
    reg.set_gossip_startup(GossipStartup::Override(f.load()));
    f.write("broken", 102, 0);
    assert_eq!(
        reg.maybe_reject_peer_reason(peer(10), GossipPeerPolicy::Any, None),
        Some(PeerRejectReason::MaxPeersReached)
    );
    assert!(reg.last_gossip_load_error().is_some());
    assert_eq!(
        reg.maybe_reject_peer_reason(peer(12), GossipPeerPolicy::Any, None),
        None
    );
    let fixed = GossipStartup::resolve(&f.0, Chain::Mainnet, Some(vec![peer(1)])).unwrap();
    reg.set_gossip_startup(fixed);
    assert_eq!(
        reg.maybe_reject_peer_reason(peer(12), GossipPeerPolicy::Any, None),
        Some(PeerRejectReason::MaxPeersReached)
    );
    assert!(reg.last_gossip_load_error().is_none());
}

#[test]
fn retry_from_initial_list_holds_snapshot_until_a_new_search() {
    use node_runtime::peer_sync::NvStreamCandidates;

    let f = Fixture::new();
    let mut source = GossipStartup::Override(f.load());
    let mut first = NvStreamCandidates::from_startup_at(&mut source, utc("01"));
    f.write(REPLACEMENT, 101, 0);
    let mut second = NvStreamCandidates::from_startup_at(&mut source, utc("07"));
    for _ in 0..2 {
        let failed = first
            .attempt(
                || panic!(),
                |_, _, _| Err::<(), _>(NodeError::PeerFull),
                |_| Ok(vec![]),
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(failed.ip, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(failed.discovery.unwrap().unwrap(), 0);
    }
    let failed = second
        .attempt(
            || panic!(),
            |_, _, _| Err::<(), _>(NodeError::PeerFull),
            |_| panic!(),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(failed.ip, Ipv4Addr::new(192, 0, 2, 2));
    assert!(failed.discovery.is_none());
}

#[test]
fn explicit_file_reload_skips_equal_stamp_and_commits_the_full_newer_snapshot() {
    let f = Fixture::new();
    let path = f.0.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
    let mut loader = f.load();
    let initial = loader.current().clone();
    let stamp = loader.cached_stamp();

    // #115 0x1502881 discards fractions. Equality at 0x57d302c skips even
    // malformed input, while the next whole second reaches the decoder.
    f.write("{", 100, 999_999_999);
    assert_eq!(loader.try_reload_file(&path), Ok(false));
    f.write("{", 101, 0);
    assert!(matches!(
        loader.try_reload_file(&path),
        Err(NodeError::InvalidConfigFln { .. })
    ));
    assert_eq!(loader.current(), &initial);
    assert_eq!(loader.cached_stamp(), stamp);

    // Repair at the rejected timestamp. 0x57d311e copies the whole payload
    // without checking the root count or chain again.
    f.write(
        r#"{"root_node_ips":[],"chain":"Sandbox","try_new_peers":false,"reserved_peer_ips":["192.0.2.9"],"n_gossip_peers":0,"split_client_blocks":true}"#,
        101,
        0,
    );
    assert_eq!(loader.try_reload_file(&path), Ok(true));
    let accepted = loader.current().clone();
    assert!(accepted.root_node_ips.is_empty());
    assert_eq!(accepted.chain, Chain::Sandbox);
    assert!(!accepted.try_new_peers);
    assert_eq!(
        accepted.reserved_peer_ips,
        [Ipv4Addr::new(192, 0, 2, 9)].into()
    );
    assert_eq!(accepted.n_gossip_peers, Some(0));
    assert!(accepted.split_client_blocks);
    assert_eq!(loader.cached_stamp(), [stamp[0], 101, 0]);

    f.write(INITIAL, 101, 0);
    assert_eq!(loader.try_reload_file(&path), Ok(false));
    assert_eq!(loader.current(), &accepted);
}

#[test]
fn explicit_override_keeps_the_decoder_error_across_an_equal_stamp() {
    let f = Fixture::new();
    let path = f.0.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
    let mut loader = f.load();
    f.write("{", 101, 0);
    let error = loader.try_reload_file(&path).unwrap_err();
    assert_eq!(loader.last_load_error(), Some(&error));
    f.write(REPLACEMENT, 100, 0);
    assert_eq!(loader.try_reload_file(&path), Ok(false));
    assert_eq!(loader.last_load_error(), Some(&error));
    f.write(REPLACEMENT, 101, 0);
    assert_eq!(loader.try_reload_file(&path), Ok(true));
    assert_eq!(loader.last_load_error(), None);
}

#[test]
fn unrelated_path_reload_keeps_the_watched_files_decoder_error() {
    let f = Fixture::new();
    let path = f.0.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
    let mut loader = f.load();
    f.write("{", 101, 0);
    let error = loader.try_reload_file(&path).unwrap_err();
    assert_eq!(loader.last_load_error(), Some(&error));

    // A newer, unrelated file reloads successfully but is not the watched
    // override: its success must not clear the watched file's error, just
    // as its failure would not replace that error.
    let other = f.0.join("other_gossip_config.json");
    fs::write(&other, REPLACEMENT).unwrap();
    File::open(&other)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::new(102, 0))
        .unwrap();
    assert_eq!(loader.try_reload_file(&other), Ok(true));
    assert_eq!(loader.last_load_error(), Some(&error));

    // Repairing the watched file itself still clears the error.
    f.write(REPLACEMENT, 103, 0);
    assert_eq!(loader.try_reload_file(&path), Ok(true));
    assert_eq!(loader.last_load_error(), None);
}
