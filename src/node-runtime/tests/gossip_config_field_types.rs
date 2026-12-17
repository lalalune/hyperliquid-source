//! RE-012 #115: GossipConfigInner field shapes against the records derived from the
//! Debug formatter 0x5656a20, its field vtables and the reserved set's drop 0x5249e80
//! (research/work-items/RE-012-node115-gossip-config-field-types).

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use node_runtime::gossip_config::RootNodeIp;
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
