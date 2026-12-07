use node_runtime::peer_report::{
    ChildPeerStatus, DuplicateChildPeerAddress, child_peers_status_line,
};
use std::net::Ipv4Addr;

#[test]
fn emits_an_empty_snapshot_and_one_lf() {
    assert_eq!(
        child_peers_status_line("2026-01-02T03:04:05", &[]).unwrap(),
        "[\"2026-01-02T03:04:05\",[\"child_peers status\",[]]]\n"
    );
}

#[test]
fn emits_ordered_pairs_with_case_sensitive_key_flag_bit_and_unsigned_count() {
    let peers = [
        ChildPeerStatus {
            address: Ipv4Addr::new(192, 0, 2, 10),
            verified_flags: 2,
            connection_count: u64::MAX,
        },
        ChildPeerStatus {
            address: Ipv4Addr::new(0, 0, 0, 0),
            verified_flags: 3,
            connection_count: 0,
        },
    ];
    assert_eq!(
        child_peers_status_line("T", &peers).unwrap(),
        concat!(
            r#"["T",["child_peers status",[[{"Ip":"192.0.2.10"},{"verified":false,"connection_count":18446744073709551615}],"#,
            r#"[{"Ip":"0.0.0.0"},{"verified":true,"connection_count":0}]]]]"#,
            "\n"
        )
    );
}

#[test]
fn duplicate_addresses_do_not_form_a_record() {
    let address = Ipv4Addr::new(192, 0, 2, 10);
    let peers = [
        ChildPeerStatus {
            address,
            verified_flags: 1,
            connection_count: 2,
        },
        ChildPeerStatus {
            address,
            verified_flags: 0,
            connection_count: 7,
        },
    ];
    assert_eq!(
        child_peers_status_line("T", &peers),
        Err(DuplicateChildPeerAddress(address))
    );
}
