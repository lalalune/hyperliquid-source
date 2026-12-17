use node115_db::db_home::DbHome;
use node115_db::owned_db_home::{OpenProfile, OwnedDbOpenConfig};
use node115_db::rocks_db::{PersistentShardKvStore, RocksDbShard};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

#[test]
fn bundle_names_are_case_sensitive_substrings_in_the_rendered_home() {
    for name in ["EvmState", "preExchangePost", "/a/Rpc", "Rpc/dir", "∂Rpc∑"] {
        assert!(DbHome::new(Path::new(name)).is_err(), "{name}");
    }
    let error = DbHome::new(Path::new("Rpc/Exchange")).unwrap_err();
    assert_eq!(
        error.to_string(),
        "db_home contains db_bundle in path: Exchange"
    );
    for name in [
        "db_bundle",
        "exchange",
        "rpc",
        "EVMSTATE",
        "EvmStat",
        "Ev/mState",
    ] {
        assert!(DbHome::new(Path::new(name)).is_ok(), "{name}");
    }
}

#[test]
fn block_size_follows_the_open_body_even_with_cache_override() {
    for (profile, size) in [(OpenProfile::Live, 0x4000), (OpenProfile::Slow, 0x8000)] {
        for (flag, gib) in [(0, 999), (1, 0), (1, 4), (3, 1 << 34)] {
            let options = OwnedDbOpenConfig::for_profile(profile, flag, gib);
            assert_eq!(options.block_size, size);
            assert_eq!(options.companion_bytes, 0x8000000);
        }
    }
}

#[test]
fn opening_a_shard_checks_its_bundle_group_before_creating_directories() {
    use RocksDbShard::{EvmState, Exchange, Rpc};
    let base = std::env::temp_dir().join(format!("db-guard-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    for (name, denied, allowed) in [
        ("aRpc", Exchange, EvmState),
        ("Exchange2", Rpc, EvmState),
        ("EvmState", EvmState, Exchange),
    ] {
        let root = base.join(name);
        let error = PersistentShardKvStore::open(&root, denied).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(!root.exists());
        PersistentShardKvStore::open(&root, allowed).unwrap();
    }
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn writer_names_follow_the_configuration_mask_and_table_kind() {
    use node115_db::db_hub::DbKind;
    assert_eq!(format!("{:?}", DbKind::ALL[4]), "PortfolioSamples");
    assert_eq!(format!("{:?}", DbKind::ALL[25]), "SettledQuestions");
    for (index, kind) in DbKind::ALL.into_iter().enumerate() {
        let path = match index {
            21 => Some("dhs/EvmTxs"),
            22 => Some("dhs/EvmBlockNumbers"),
            23 => Some("dhs/EvmBlocks"),
            _ => None,
        };
        for aws in 0..=u8::MAX {
            let offset = aws.wrapping_sub(10);
            let skip = offset < 23 && 0x41fe01u32 & (1 << offset) != 0;
            let expected = if skip { None } else { path };
            assert_eq!(
                kind.dhs_writer_name(aws).as_deref(),
                expected,
                "{index}/{aws}"
            );
        }
    }
}

#[test]
fn default_hub_spelling_preserves_the_literal_separator() {
    use node115_db::db_hub::default_db_hub_path;

    // Path equality would hide the extra separator in the registration key.
    for (cham, expected) in [
        ("", "/hyperliquid_data/db_hub"),
        ("/", "//hyperliquid_data/db_hub"),
        ("α//", "α///hyperliquid_data/db_hub"),
        ("./data", "./data/hyperliquid_data/db_hub"),
    ] {
        assert_eq!(default_db_hub_path(Path::new(cham)).as_os_str(), expected);
    }
}

#[test]
fn auxiliary_open_uses_the_default_home_only_for_nonzero_input() {
    use node115_db::db_hub::auxiliary_db_hub_path;

    let base = std::env::temp_dir().join(format!("db-aux-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    let cham = base.join("cham/");
    assert!(auxiliary_db_hub_path(&cham, 0).is_none());
    assert!(!cham.exists());

    let expected = base.join("cham//hyperliquid_data/db_hub");
    for flag in [1, 2, 0x80, 0xff] {
        let home = auxiliary_db_hub_path(&cham, flag).unwrap();
        assert_eq!(home.as_os_str(), expected.as_os_str());
    }
    let home = auxiliary_db_hub_path(&cham, 1).unwrap();
    for shard in [RocksDbShard::Exchange, RocksDbShard::Rpc] {
        let store = PersistentShardKvStore::open(&home, shard).unwrap();
        assert_eq!(
            store.root_dir().as_os_str(),
            expected.join(shard.dir_name()).as_os_str()
        );
        assert!(store.root_dir().is_dir());
    }
    assert!(!home.join("EvmState").exists());
    fs::remove_dir_all(base).unwrap();
}
