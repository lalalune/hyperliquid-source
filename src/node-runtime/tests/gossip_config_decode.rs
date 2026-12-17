use std::net::Ipv4Addr;

use node_runtime::Chain;
use node_runtime::gossip_config::{GossipConfigFile, RootNodeIp};

const MINIMAL_JSON: &str =
    r#"{"root_node_ips":[{"Ip":"127.0.0.1"}],"try_new_peers":false,"chain":"Testnet"}"#;
// Three positional fields: one Ip variant with four binary octets, false, Testnet.
const MINIMAL_RMP: &[u8] = b"\x93\x91\x81\xa2Ip\x94\x7f\x00\x00\x01\xc2\xa7Testnet";

#[test]
fn map_sequence_and_binary_project_the_same_fields() {
    let expected = GossipConfigFile::from_json(MINIMAL_JSON).unwrap();
    assert_eq!(
        expected.root_node_ips,
        [RootNodeIp::Ip(Ipv4Addr::LOCALHOST)]
    );
    assert_eq!(expected.chain, Chain::Testnet);
    assert!(!expected.try_new_peers);
    assert!(expected.reserved_peer_ips.is_empty());
    assert_eq!(expected.n_gossip_peers, None);
    assert!(!expected.split_client_blocks);
    let positional = r#"[[{"Ip":"127.0.0.1"}],false,"Testnet"]"#;
    assert_eq!(GossipConfigFile::from_json(positional).unwrap(), expected);
    assert_eq!(
        GossipConfigFile::from_msgpack(MINIMAL_RMP).unwrap(),
        expected
    );

    let all = r#"{"root_node_ips":[{"Ip":"127.0.0.1"},{"Ip":"127.0.0.1"}],"try_new_peers":true,"chain":{"Mainnet":null},"reserved_peer_ips":["127.1.2.3","127.1.2.3"],"n_gossip_peers":0,"split_client_blocks":true,"future":{"extra":[null,false]}}"#;
    let explicit = GossipConfigFile::from_json(all).unwrap();
    assert_eq!(explicit.root_node_ips.len(), 2);
    assert_eq!(explicit.reserved_peer_ips.len(), 1);
    assert!(
        explicit
            .reserved_peer_ips
            .contains(&Ipv4Addr::new(127, 1, 2, 3))
    );
    assert_eq!(explicit.n_gossip_peers, Some(0));
    assert!(explicit.split_client_blocks && explicit.try_new_peers);
    assert_eq!(explicit.chain, Chain::Mainnet);
    assert_eq!(explicit.into_runtime().unwrap().n_gossip_peers, Some(0));
    for chain in [Chain::Local, Chain::Sandbox, Chain::Testnet, Chain::Mainnet] {
        let input = format!(r#"[[],true,"{}",[],null]"#, chain.as_str());
        let decoded = GossipConfigFile::from_json(&input).unwrap();
        assert_eq!(decoded.chain, chain);
        assert_eq!(decoded.n_gossip_peers, None);
    }
}

#[test]
fn required_fields_duplicates_trailing_data_and_corrupt_payloads() {
    for (field, value) in [
        ("root_node_ips", r#"[{"Ip":"127.0.0.1"}]"#),
        ("try_new_peers", "false"),
        ("chain", r#""Testnet""#),
    ] {
        let pair = format!(r#""{field}":{value}"#);
        let missing = MINIMAL_JSON
            .replace(&pair, "")
            .replace("{,", "{")
            .replace(",,", ",")
            .replace(",}", "}");
        assert!(
            GossipConfigFile::from_json(&missing)
                .unwrap_err()
                .to_string()
                .contains(&format!("missing field `{field}`"))
        );
        let duplicate = format!("{},{pair}}}", MINIMAL_JSON.strip_suffix('}').unwrap());
        assert!(
            GossipConfigFile::from_json(&duplicate)
                .unwrap_err()
                .to_string()
                .contains(&format!("duplicate field `{field}`"))
        );
    }
    for bad in [
        r#"[["127.0.0.1"],false,"Testnet"]"#,
        r#"[[{"Ip":"::1"}],false,"Testnet"]"#,
        r#"[[{"ip":"127.0.0.1"}],false,"Testnet"]"#,
        r#"[[],false,"testnet"]"#,
        r#"[[],false,"Testnet",[],18446744073709551616]"#,
        r#"[[],false,"Testnet",[],-1]"#,
        r#"[[],false,"Testnet",[],null,false,0]"#,
    ] {
        assert!(GossipConfigFile::from_json(bad).is_err(), "{bad}");
    }
    // Empty roots decode successfully. Runtime admission performs the nonempty check.
    assert!(
        GossipConfigFile::from_json(r#"[[],false,"Testnet",[],null]"#)
            .unwrap()
            .into_runtime()
            .is_err()
    );
    assert!(GossipConfigFile::from_json(&format!("{MINIMAL_JSON}\t\r\n ")).is_ok());
    assert!(GossipConfigFile::from_json(&format!("{MINIMAL_JSON}\x0b")).is_err());
    assert!(GossipConfigFile::from_json(&format!("{MINIMAL_JSON}{{}}")).is_err());
    for end in 0..MINIMAL_RMP.len() {
        assert!(GossipConfigFile::from_msgpack(&MINIMAL_RMP[..end]).is_err());
    }
    let mut trailing = MINIMAL_RMP.to_vec();
    trailing.extend_from_slice(&[0xc1, 0xc1]);
    assert_eq!(
        GossipConfigFile::from_msgpack(&trailing).unwrap(),
        GossipConfigFile::from_json(MINIMAL_JSON).unwrap()
    );
}

#[test]
fn named_binary_fields_share_duplicate_rules_and_bound_nested_values() {
    // Fixmap containing all six named fields. Keys and values are literal MessagePack bytes.
    let fields: &[(&[u8], &[u8])] = &[
        (b"root_node_ips", b"\x90"),
        (b"try_new_peers", b"\xc3"),
        (b"chain", b"\xa7Sandbox"),
        (b"reserved_peer_ips", b"\x90"),
        (b"n_gossip_peers", b"\xcf\xff\xff\xff\xff\xff\xff\xff\xff"),
        (b"split_client_blocks", b"\xc2"),
    ];
    let append = |bytes: &mut Vec<u8>, key: &[u8], value: &[u8]| {
        bytes.push(0xa0 + key.len() as u8);
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(value);
    };
    let mut msg = vec![0x86];
    for &(key, value) in fields {
        append(&mut msg, key, value);
    }
    let config = GossipConfigFile::from_msgpack(&msg).unwrap();
    assert_eq!(config.chain, Chain::Sandbox);
    assert_eq!(config.n_gossip_peers, Some(usize::MAX));
    for &(key, value) in fields {
        let mut duplicate = msg.clone();
        duplicate[0] = 0x87;
        append(&mut duplicate, key, value);
        let error = GossipConfigFile::from_msgpack(&duplicate)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("duplicate field") && error.contains(std::str::from_utf8(key).unwrap())
        );
    }
    msg[0] = 0x87;
    let nested = |depth| {
        let mut extra = msg.clone();
        let mut value = vec![0x91; depth];
        value.push(0xc0);
        append(&mut extra, b"future", &value);
        GossipConfigFile::from_msgpack(&extra)
    };
    assert!(nested(30).is_ok());
    assert!(nested(31).is_err());
}

#[cfg(unix)]
#[test]
fn file_routes_and_retries_use_real_decoders() {
    use node_runtime::{GossipConfigInner, GossipConfigReloader};
    use std::fs::{self, File};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hl-gossip-file-codec-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("override.RmP");
    let hidden = dir.join(".rmp");
    fs::write(&path, MINIMAL_RMP).unwrap();
    fs::write(&hidden, MINIMAL_JSON).unwrap();
    assert_eq!(
        GossipConfigFile::read(&path).unwrap(),
        GossipConfigFile::read(&hidden).unwrap()
    );
    assert!(GossipConfigFile::read(&dir).is_err());
    assert!(GossipConfigFile::read(&dir.join("absent")).is_err());
    let stamp = UNIX_EPOCH + Duration::from_secs(86_400);
    let tick = || File::open(&path).unwrap().set_modified(stamp).unwrap();
    let seed =
        GossipConfigInner::default_for_chain(Chain::Local, vec![Ipv4Addr::LOCALHOST]).unwrap();
    let mut reloader = GossipConfigReloader::new(seed, [0; 3]).unwrap();
    fs::write(&path, MINIMAL_JSON).unwrap();
    tick();
    assert!(reloader.try_reload_file(&path).is_err());
    assert_eq!(reloader.cached_stamp(), [0; 3]);
    fs::write(&path, MINIMAL_RMP).unwrap();
    tick();
    assert!(reloader.try_reload_file(&path).unwrap());
    assert_eq!(reloader.current().chain, Chain::Testnet);
    fs::write(&path, [0xc1]).unwrap();
    tick();
    assert!(!reloader.try_reload_file(&path).unwrap());
    fs::write(&hidden, [0xff]).unwrap();
    assert!(GossipConfigFile::read(&hidden).is_err());
    fs::remove_dir_all(dir).unwrap();
}
