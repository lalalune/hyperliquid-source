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

#[test]
fn second_snapshot_replaces_the_first_only_on_change() {
    let mut cache = node_runtime::peer_report::ChildPeerReportCache::default();
    let first = ChildPeerStatus {
        address: Ipv4Addr::new(192, 0, 2, 10),
        verified_flags: 0,
        connection_count: 1,
    };
    let second = ChildPeerStatus {
        verified_flags: 1,
        ..first
    };
    let stamp = "2026-01-02T03:04:05";
    let initial = cache.line_if_changed(stamp, vec![first]).unwrap().unwrap();
    let changed = cache.line_if_changed(stamp, vec![second]).unwrap().unwrap();
    assert_eq!(
        changed,
        "[\"2026-01-02T03:04:05\",[\"child_peers status\",[[{\"Ip\":\"192.0.2.10\"},{\"verified\":true,\"connection_count\":1}]]]]\n"
    );
    assert_eq!(cache.line_if_changed("later", vec![second]), Ok(None));
    assert_eq!(
        cache.line_if_changed(stamp, vec![first, second]),
        Err(DuplicateChildPeerAddress(first.address))
    );
    assert_eq!(cache.line_if_changed(stamp, vec![second]), Ok(None));

    // Raw byte control: same encoded boolean, different comparison byte.
    let raw = ChildPeerStatus {
        verified_flags: 3,
        ..second
    };
    assert_eq!(cache.line_if_changed(stamp, vec![raw]), Ok(Some(changed)));
    assert_eq!(cache.line_if_changed(stamp, vec![raw]), Ok(None));
    assert_eq!(cache.line_if_changed(stamp, vec![first]), Ok(Some(initial)));
}

#[test]
fn absent_empty_and_count_only_changes_are_distinct() {
    let mut cache = node_runtime::peer_report::ChildPeerReportCache::default();
    let row = ChildPeerStatus {
        address: Ipv4Addr::new(192, 0, 2, 10),
        verified_flags: 0,
        connection_count: 1,
    };
    let two = ChildPeerStatus {
        connection_count: 2,
        ..row
    };
    for (rows, expected) in [
        (vec![], true),
        (vec![], false),
        (vec![row], true),
        (vec![two], true),
        (vec![two], false),
        (vec![], true),
        (vec![], false),
    ] {
        assert_eq!(
            cache.line_if_changed("T", rows).unwrap().is_some(),
            expected
        );
    }
}
