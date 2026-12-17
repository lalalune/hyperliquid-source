//! Exact vectors from interpreting the node #115 bytes of both count steps
//! (0x29f7280, 0x29f7780) and both teardowns (0x2af96d8.., 0x2af9e6e..) in
//! research/work-items/RE-012-node115-external-tx-admission. Every row seeds
//! the model with the emulated input count and compares the outcome, the
//! output count and the key fields.

use super::*;

const COUNT_STEP: &str = include_str!(
    "../../../../../research/work-items/RE-012-node115-external-tx-admission/vectors.tsv"
);
const TEARDOWN: &str = include_str!(
    "../../../../../research/work-items/RE-012-node115-external-tx-admission/teardown.tsv"
);

/// The peer port the emulation placed in the SocketAddr (never in the key).
const PEER_PORT: u16 = 0xc0de;

fn table(text: &str) -> Vec<std::collections::BTreeMap<&str, &str>> {
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    lines
        .map(|line| {
            let cells: Vec<&str> = line.split('\t').collect();
            assert_eq!(cells.len(), header.len(), "{line}");
            header.iter().copied().zip(cells).collect()
        })
        .collect()
}

/// The native key's variant byte and active address bytes.
fn native_key(ip: IpAddr) -> (u8, String) {
    let (variant, octets) = match ip {
        IpAddr::V4(v4) => (0, v4.octets().to_vec()),
        IpAddr::V6(v6) => (1, v6.octets().to_vec()),
    };
    (variant, octets.iter().map(|b| format!("{b:02x}")).collect())
}

fn key_of(row: &std::collections::BTreeMap<&str, &str>) -> PeerKey {
    let ip: IpAddr = row["address"].parse().unwrap();
    let key = PeerKey {
        ip,
        listener_port: row["listener_port"].parse().unwrap(),
    };
    if row["key_variant"] != "-" {
        let (variant, octets) = native_key(ip);
        assert_eq!(variant.to_string(), row["key_variant"], "{row:?}");
        assert_eq!(octets, row["key_addr"], "{row:?}");
        assert_eq!(key.listener_port.to_string(), row["key_port"], "{row:?}");
    }
    key
}

#[test]
fn count_steps_match_both_emulated_builders() {
    let rows = table(COUNT_STEP);
    assert_eq!(rows.len(), 40);
    let mut seen = [0; 2];
    for row in &rows {
        let key = key_of(row);
        let count_in: u64 = row["count_in"].parse().unwrap();
        let counts = PeerCounts::new();
        counts.0.lock().insert(key, count_in);
        let peer = SocketAddr::new(key.ip, PEER_PORT);
        let admitted = match row["builder"] {
            // Arm 1 runs its own checks before 0x29f7280; the builder alone is
            // the count step. An IPv4 row passes the gate here to reach it.
            "network" => {
                seen[0] += 1;
                if key.ip.is_ipv4() {
                    let before = counts.count(key);
                    let outcome = admit_network_peer(&counts, peer, key.listener_port, |_| true);
                    counts.0.lock().insert(key, before.unwrap());
                    assert_eq!(
                        outcome == Admission::Admitted,
                        row["outcome"] == "admitted",
                        "{row:?}"
                    );
                } else {
                    assert_eq!(
                        admit_network_peer(&counts, peer, key.listener_port, |_| true),
                        Admission::ClosedIpv6
                    );
                    assert_eq!(counts.count(key), Some(count_in));
                }
                counts.try_acquire(key)
            }
            "external_tx" => {
                seen[1] += 1;
                let outcome = admit_external_tx_peer(&counts, peer, key.listener_port);
                assert_ne!(outcome, Admission::ClosedIpv6);
                assert_ne!(outcome, Admission::ClosedNotNode);
                outcome == Admission::Admitted
            }
            other => panic!("unknown builder {other}"),
        };
        assert_eq!(admitted, row["outcome"] == "admitted", "{row:?}");
        assert_eq!(
            counts.count(key),
            Some(row["count_out"].parse().unwrap()),
            "{row:?}"
        );
    }
    assert_eq!(seen, [20, 20]);
}

#[test]
fn releases_match_both_emulated_teardowns() {
    let rows = table(TEARDOWN);
    assert_eq!(rows.len(), 32);
    let mut checked = 0;
    for row in &rows {
        let key = key_of(row);
        let counts = PeerCounts::new();
        match row["lookup"] {
            "found" => {
                counts
                    .0
                    .lock()
                    .insert(key, row["count_in"].parse().unwrap());
                counts.release(key);
                assert_eq!(
                    counts.count(key),
                    Some(row["count_out"].parse().unwrap()),
                    "{row:?}"
                );
            }
            // A missing key (or an empty tree) is left missing, never inserted.
            "missing" | "empty" => {
                assert_eq!(row["count_out"], "untouched");
                counts.release(key);
                assert_eq!(counts.count(key), None);
            }
            // The lookup's index guard (index >= length) is a map-internal
            // path with no model counterpart; the native count is untouched.
            "index_past_len" => {
                assert_eq!(row["count_out"], "untouched");
                continue;
            }
            other => panic!("unknown lookup {other}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 30);
}

#[test]
fn one_registry_counts_both_listeners_apart() {
    // Same peer, both listener ports: the cap applies per port.
    let counts = PeerCounts::new();
    let peer = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), PEER_PORT));
    for port in [4003, 3998] {
        for expected in [
            Admission::Admitted,
            Admission::Admitted,
            Admission::ClosedOverLimit,
        ] {
            let outcome = if port == 4003 {
                admit_network_peer(&counts, peer, port, |_| true)
            } else {
                admit_external_tx_peer(&counts, peer, port)
            };
            assert_eq!(outcome, expected, "port {port}");
        }
    }
    // A release on one port frees a slot there only.
    let external = PeerKey {
        ip: peer.ip(),
        listener_port: 3998,
    };
    counts.release(external);
    assert_eq!(
        admit_external_tx_peer(&counts, peer, 3998),
        Admission::Admitted
    );
    assert_eq!(
        admit_network_peer(&counts, peer, 4003, |_| true),
        Admission::ClosedOverLimit
    );
}
