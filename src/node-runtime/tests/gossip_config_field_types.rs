//! RE-012 #115: GossipConfigInner field shapes against the records derived from the
//! Debug formatter 0x5656a20, its field vtables and the reserved set's drop 0x5249e80
//! (research/work-items/RE-012-node115-gossip-config-field-types).

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use node_runtime::gossip_config::{GossipConfigFile, RootNodeIp};
use node_runtime::{Chain, GossipConfigInner};
use serde_json::Value;

const RECORDS: &str = include_str!(
    "../../../research/work-items/RE-012-node115-gossip-config-field-types/records.json"
);

fn records() -> Value {
    serde_json::from_str(RECORDS).expect("packet records")
}

fn field<'a>(records: &'a Value, name: &str) -> &'a Value {
    records["formatter"]["fields_in_call_order"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["field"] == name)
        .expect(name)
}

fn delimiters(name: &str) -> (char, char) {
    let pair = records()["conclusion"]["debug_open_close"][name]
        .as_str()
        .expect("delimiter pair")
        .to_owned();
    let mut chars = pair.chars();
    (chars.next().unwrap(), chars.next().unwrap())
}

/// The value printed for `name`, up to and including its closing delimiter.
fn rendered<'a>(debug: &'a str, name: &str, close: char) -> &'a str {
    let start = debug.find(&format!("{name}: ")).expect(name) + name.len() + 2;
    let rest = &debug[start..];
    &rest[..rest.find(close).expect("closing delimiter") + close.len_utf8()]
}

fn base() -> GossipConfigInner {
    GossipConfigInner::default_for_chain(Chain::Testnet, vec![Ipv4Addr::new(192, 0, 2, 9)]).unwrap()
}

fn sample() -> GossipConfigInner {
    let mut cfg = base();
    // Out of order and repeated on purpose: #115 keeps this field as an ordered set.
    for ip in [[10, 0, 0, 2], [9, 0, 0, 7], [10, 0, 0, 2]] {
        cfg.reserved_peer_ips.insert(Ipv4Addr::from(ip));
    }
    cfg
}

#[test]
fn fields_print_in_the_binary_formatter_order() {
    let records = records();
    let names: Vec<&str> = records["formatter"]["fields_in_call_order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["field"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 6);
    let debug = format!("{:?}", sample());
    let at: Vec<usize> = names
        .iter()
        .map(|n| debug.find(&format!("{n}: ")).expect(n))
        .collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "{names:?} in {debug}");
}

#[test]
fn reserved_peers_print_as_the_binary_set_in_address_order() {
    let (open, close) = delimiters("reserved_peer_ips");
    assert_eq!((open, close), ('{', '}'));
    let debug = format!("{:?}", sample());
    assert_eq!(
        rendered(&debug, "reserved_peer_ips", close),
        format!("{open}9.0.0.7, 10.0.0.2{close}")
    );
    let empty = format!("{:?}", base());
    assert_eq!(
        rendered(&empty, "reserved_peer_ips", close),
        format!("{open}{close}")
    );
}

#[test]
fn reserved_set_layout_is_a_four_byte_key_btree() {
    let records = records();
    assert_eq!(
        field(&records, "reserved_peer_ips")["size"],
        format!("{:#x}", std::mem::size_of::<BTreeSet<Ipv4Addr>>())
    );
    let drop = records["reserved_peer_ips_drop"].as_array().unwrap();
    let bytes = |va: &str| {
        drop.iter()
            .find(|r| r["va"] == va)
            .and_then(|r| r["bytes"].as_str())
            .unwrap()
            .to_owned()
    };
    // Leaf: parent pointer, 11 keys, parent index u16, length u16. Internal: plus 12 edges.
    let leaf = (8 + 11 * std::mem::size_of::<Ipv4Addr>() + 2 + 2) as u32;
    let internal = leaf + 12 * 8;
    assert_eq!(bytes("0x5249eaa"), format!("41bf{:08x}", leaf.swap_bytes()));
    assert_eq!(
        &bytes("0x5249fa8")[..10],
        format!("be{:08x}", internal.swap_bytes())
    );
}

#[test]
fn root_entries_match_the_binary_ip_tuple() {
    let records = records();
    let name = records["conclusion"]["root_element_debug_name"]
        .as_str()
        .unwrap();
    let (open, close) = delimiters("root_node_ips");
    assert_eq!((open, close), ('[', ']'));
    let entries = vec![
        RootNodeIp::Ip(Ipv4Addr::new(192, 0, 2, 9)),
        RootNodeIp::Ip(Ipv4Addr::new(192, 0, 2, 1)),
    ];
    assert_eq!(
        format!("{entries:?}"),
        format!("{open}{name}(192.0.2.9), {name}(192.0.2.1){close}")
    );
}

/// Reserved addresses out of order and repeated, in the four forms the #115 visitors accept.
/// Each entry goes through the ordered insert 0x51d3ca0 (RE-012-node115-gossip-config-decoder).
/// The tracker then moves all 0x48 decoded bytes, set included, into its current config
/// (0x57d3148..0x57d3178, RE-012-node115-gossip-override-cadence). The runtime value keeps
/// every distinct address.
const RESERVED_JSON: &str = r#"{"root_node_ips":[{"Ip":"127.0.0.1"}],"try_new_peers":false,"chain":"Testnet","reserved_peer_ips":["10.0.0.2","9.0.0.7","10.0.0.2"]}"#;
const RESERVED_JSON_SEQ: &str =
    r#"[[{"Ip":"127.0.0.1"}],false,"Testnet",["10.0.0.2","9.0.0.7","10.0.0.2"]]"#;
const RMP_ROOTS: &[u8] = b"\x91\x81\xa2Ip\x94\x7f\x00\x00\x01";
// Binary IPv4 entries are four-octet tuples: 10.0.0.2, 9.0.0.7, 10.0.0.2.
const RMP_RESERVED: &[u8] = b"\x93\x94\x0a\x00\x00\x02\x94\x09\x00\x00\x07\x94\x0a\x00\x00\x02";

fn reserved_inputs() -> Vec<(&'static str, GossipConfigFile)> {
    let mut seq = vec![0x94];
    seq.extend_from_slice(RMP_ROOTS);
    seq.extend_from_slice(b"\xc2\xa7Testnet");
    seq.extend_from_slice(RMP_RESERVED);
    let fields: [(&[u8], &[u8]); 4] = [
        (b"root_node_ips", RMP_ROOTS),
        (b"try_new_peers", b"\xc2"),
        (b"chain", b"\xa7Testnet"),
        (b"reserved_peer_ips", RMP_RESERVED),
    ];
    let mut map = vec![0x84];
    for (key, value) in fields {
        map.push(0xa0 + key.len() as u8);
        map.extend_from_slice(key);
        map.extend_from_slice(value);
    }
    vec![
        (
            "json map",
            GossipConfigFile::from_json(RESERVED_JSON).unwrap(),
        ),
        (
            "json seq",
            GossipConfigFile::from_json(RESERVED_JSON_SEQ).unwrap(),
        ),
        ("rmp seq", GossipConfigFile::from_msgpack(&seq).unwrap()),
        ("rmp map", GossipConfigFile::from_msgpack(&map).unwrap()),
    ]
}

fn reserved(ips: &[[u8; 4]]) -> BTreeSet<Ipv4Addr> {
    ips.iter().copied().map(Ipv4Addr::from).collect()
}

#[test]
fn decoded_reserved_sets_reach_the_runtime_config_unchanged() {
    let (open, close) = delimiters("reserved_peer_ips");
    let expected = reserved(&[[9, 0, 0, 7], [10, 0, 0, 2]]);
    let inputs = reserved_inputs();
    assert_eq!(inputs.len(), 4);
    for (form, file) in inputs {
        assert_eq!(file.reserved_peer_ips, expected, "{form}");
        let runtime = file.into_runtime().unwrap();
        assert_eq!(runtime.reserved_peer_ips, expected, "{form}");
        assert_eq!(
            rendered(&format!("{runtime:?}"), "reserved_peer_ips", close),
            format!("{open}9.0.0.7, 10.0.0.2{close}"),
            "{form}"
        );
    }
}

/// Startup (0x57d25e0) and the reload poll (0x57d2f80) both keep the whole decoded set.
#[cfg(unix)]
#[test]
fn startup_and_reload_keep_every_decoded_reserved_address() {
    use node_runtime::OVERRIDE_GOSSIP_CONFIG_FILENAME;
    use node_runtime::gossip_config::GossipStartup;
    use node115_base::time::NaiveDateTime;
    use std::fs::{self, File};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "hl-gossip-reserved-set-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    let path = dir.join(OVERRIDE_GOSSIP_CONFIG_FILENAME);
    let write = |text: &str, secs: u64| {
        fs::write(&path, text).unwrap();
        File::open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    };
    write(RESERVED_JSON, 100);
    let GossipStartup::Override(mut tracker) =
        GossipStartup::resolve(&dir, Chain::Testnet, None).unwrap()
    else {
        panic!("a regular override file selects the tracker")
    };
    assert_eq!(
        tracker.current().reserved_peer_ips,
        reserved(&[[9, 0, 0, 7], [10, 0, 0, 2]])
    );
    write(
        &RESERVED_JSON.replace(
            r#"["10.0.0.2","9.0.0.7","10.0.0.2"]"#,
            r#"["10.0.0.3","9.0.0.8","10.0.0.3","9.0.0.7"]"#,
        ),
        101,
    );
    let now = NaiveDateTime::parse_from_str("2026-01-01 00:00:00", "%Y-%m-%d %H:%M:%S").unwrap();
    assert!(tracker.poll_override_at(now));
    assert_eq!(
        tracker.current().reserved_peer_ips,
        reserved(&[[9, 0, 0, 7], [9, 0, 0, 8], [10, 0, 0, 3]])
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_list_shaped_reserved_field_does_not_match_the_records() {
    let (open, close) = delimiters("reserved_peer_ips");
    let as_list = format!(
        "{:?}",
        vec![
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(9, 0, 0, 7),
            Ipv4Addr::new(10, 0, 0, 2),
        ]
    );
    assert_ne!(as_list, format!("{open}9.0.0.7, 10.0.0.2{close}"));
}
