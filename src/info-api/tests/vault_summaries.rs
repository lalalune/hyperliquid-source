//! Binds the `vaultSummaries` writer to the observations re-derived from node #115 by
//! `research/work-items/RE-012-node115-vault-summaries-response/verify.py`, the cache read,
//! builder and cutoff to the vectors that
//! `research/work-items/RE-012-node115-vault-summaries-cache-read/verify.py` emulates from the
//! target bytes, and the cache's startup state to the construction that
//! `research/work-items/RE-012-node115-vault-summaries-cache-writers/verify.py` derives.
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot, VaultSnapshot};
use info_api::request::InfoRequestKind;
use info_api::response::vault_summaries::{
    creation_cutoff, select_vault_summaries, write_vault_summaries, VaultRelationship,
    VaultSummary, VaultSummaryCache, VaultSummarySource, RECENT_CREATION_WINDOW_MILLIS, TVL_SCALE,
    VAULT_SUMMARY_FIELDS,
};

const RECORDS: &str = include_str!(
    "../../../research/work-items/RE-012-node115-vault-summaries-response/records.json"
);
const CACHE_READ: &str = include_str!(
    "../../../research/work-items/RE-012-node115-vault-summaries-cache-read/records.json"
);
const CACHE_WRITERS: &str = include_str!(
    "../../../research/work-items/RE-012-node115-vault-summaries-cache-writers/records.json"
);

// Every JSON scalar that follows `"<name>": ` in `doc`, in document order.
fn scalars(doc: &'static str, name: &str) -> Vec<&'static str> {
    let needle = format!("\"{name}\": ");
    doc.match_indices(&needle)
        .map(|(at, _)| {
            let rest = &doc[at + needle.len()..];
            rest[..rest.find([',', '\n']).unwrap()].trim_matches('"')
        })
        .collect()
}

// The single JSON scalar that follows `"<name>": ` in the cache-read records.
fn scalar(name: &str) -> &'static str {
    let needle = format!("\"{name}\": ");
    let mut hits = CACHE_READ.match_indices(&needle);
    let (at, _) = hits.next().unwrap();
    assert!(hits.next().is_none(), "{name} is not unique");
    let rest = &CACHE_READ[at + needle.len()..];
    rest[..rest.find([',', '\n']).unwrap()].trim_matches('"')
}

// The string items of the array that follows `"<name>": [` in the cache-read records.
fn vectors(name: &str) -> Vec<&'static str> {
    let needle = format!("\"{name}\": [");
    let start = CACHE_READ.find(&needle).unwrap() + needle.len();
    let body = &CACHE_READ[start..];
    body[..body.find(']').unwrap()]
        .lines()
        .map(|line| line.trim().trim_end_matches(',').trim_matches('"'))
        .filter(|line| !line.is_empty())
        .collect()
}

fn address(hex: &str) -> [u8; 20] {
    let mut out = [0; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

// Every JSON value that follows `"<name>": ` in the packet's records, in document order.
fn values(name: &str) -> Vec<&'static str> {
    let needle = format!("\"{name}\": ");
    RECORDS
        .match_indices(&needle)
        .map(|(at, _)| {
            let rest = &RECORDS[at + needle.len()..];
            let end = rest.find([',', '\n']).unwrap();
            rest[..end].trim_matches('"')
        })
        .collect()
}

fn sample(relationship: VaultRelationship) -> VaultSummary {
    VaultSummary {
        name: "vault".into(),
        vault_address: [0xab; 20],
        leader: [0x01; 20],
        tvl: 2.5,
        is_closed: false,
        relationship,
        create_time_millis: 7,
    }
}

fn render(records: &[VaultSummary]) -> String {
    let mut out = Vec::new();
    write_vault_summaries(&mut out, records).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn request_tag_and_variant_index_match_the_deserializer() {
    assert_eq!(values("request_tag"), ["vaultSummaries"]);
    assert_eq!(values("field_index"), ["14"]);
    let kind = InfoRequestKind::VaultSummaries;
    assert_eq!(kind.as_wire_name(), "vaultSummaries");
    assert_eq!(kind.discriminant(), 14);
    assert_eq!(kind.payload_fields(), ["leader"]);
}

#[test]
fn record_keys_follow_the_native_writer_order() {
    assert_eq!(values("key"), VAULT_SUMMARY_FIELDS);
    let text = render(&[sample(VaultRelationship::Normal)]);
    let mut previous = 0;
    for key in VAULT_SUMMARY_FIELDS {
        let at = text.find(&format!("\"{key}\":")).unwrap();
        assert!(at > previous, "{key} out of order in {text}");
        previous = at;
    }
    assert_eq!(text.matches("\":").count(), VAULT_SUMMARY_FIELDS.len() + 1);
}

#[test]
fn relationship_tags_match_the_variant_records() {
    assert_eq!(values("enum"), ["VaultRelationship"; 3]);
    assert_eq!(values("variant"), ["normal", "child", "parent"]);
    let children = BTreeSet::from([[0x02; 20], [0x01; 20]]);
    let variants = [
        VaultRelationship::Normal,
        VaultRelationship::Child,
        VaultRelationship::Parent {
            child_addresses: children,
        },
    ];
    for (variant, name) in variants.into_iter().zip(values("variant")) {
        let text = render(&[sample(variant)]);
        assert!(
            text.contains(&format!(r#""relationship":{{"type":"{name}""#)),
            "{text}"
        );
    }
}

#[test]
fn parent_children_follow_the_btree_walk_order() {
    assert_eq!(values("key_size"), ["20"]);
    assert_eq!(values("capacity"), ["11"]);
    let children: BTreeSet<[u8; 20]> = (0u8..30).rev().map(|i| [i; 20]).collect();
    let text = render(&[sample(VaultRelationship::Parent {
        child_addresses: children,
    })]);
    let start = text.find("\"childAddresses\":[").unwrap() + "\"childAddresses\":[".len();
    let list = &text[start..start + text[start..].find(']').unwrap()];
    let written: Vec<&str> = list.split(',').map(|item| item.trim_matches('"')).collect();
    let expected: Vec<String> = (0u8..30)
        .map(|i| format!("0x{}", format!("{i:02x}").repeat(20)))
        .collect();
    assert_eq!(written, expected);
}

#[test]
fn cutoff_matches_the_emulated_handler_window() {
    assert_eq!(
        scalar("window_millis"),
        RECENT_CREATION_WINDOW_MILLIS.to_string()
    );
    let rows = vectors("cutoff_vectors");
    assert_eq!(rows.len(), 9);
    for row in rows {
        let (now, cutoff) = row.split_once(' ').unwrap();
        assert_eq!(
            creation_cutoff(now.parse().unwrap()),
            cutoff.parse::<u64>().unwrap(),
            "{row}"
        );
    }
}

#[test]
fn builder_matches_the_emulated_cache_builder() {
    assert_eq!(scalar("tvl_divisor").parse::<f64>().unwrap(), TVL_SCALE);
    let rows = vectors("builder_vectors");
    assert_eq!(rows.len(), 13);
    let relationship = VaultRelationship::Child;
    // Equities whose tvl bits differ between `/ 1e6` and `* (1.0 / 1e6)`: the rows must
    // reject a model that multiplies by the reciprocal.
    let mut reciprocal_mismatches = 0;
    for row in rows {
        let fields: Vec<&str> = row.split(' ').collect();
        let equity: i64 = fields[0].parse().unwrap();
        let tvl_bits = u64::from_str_radix(fields[2], 16).unwrap();
        if (equity as f64 * (1.0 / TVL_SCALE)).to_bits() != tvl_bits {
            reciprocal_mismatches += 1;
        }
        let source = VaultSummarySource {
            name: "v",
            vault_address: [0xa0; 20],
            leader: [0x80; 20],
            is_closed: false,
            relationship: &relationship,
            create_time_millis: fields[1].parse().unwrap(),
        };
        let record = VaultSummary::from_source(&source, equity);
        assert_eq!(record.tvl.to_bits(), tvl_bits, "{row}");
        assert_eq!(
            record.create_time_millis,
            fields[3].parse::<u64>().unwrap(),
            "{row}"
        );
    }
    assert_eq!(reciprocal_mismatches, 4);
}

#[test]
fn selection_matches_the_emulated_cache_read() {
    assert_eq!(scalar("creation_compare"), "unsigned_ge");
    assert_eq!(scalar("leader_match_skips_cutoff"), "true");
    assert_eq!(scalar("leader_bytes"), "20");
    let cache: Vec<VaultSummary> = vectors("select_records")
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let (leader, created) = row.split_once(' ').unwrap();
            VaultSummary {
                name: format!("v{i}"),
                vault_address: [0xa0 + i as u8; 20],
                leader: address(leader),
                tvl: i as f64 * 1.25 - 2.0,
                is_closed: i % 2 == 1,
                relationship: VaultRelationship::Normal,
                create_time_millis: created.parse().unwrap(),
            }
        })
        .collect();
    assert_eq!(cache.len(), 6);
    let rows = vectors("select_vectors");
    assert_eq!(rows.len(), 10);
    for row in rows {
        let (query, chosen) = row.split_once(" :").unwrap();
        let fields: Vec<&str> = query.split(' ').collect();
        // Request tag 0 ignores the address bytes; only tag 1 (`Some`) compares them.
        let leader = (fields[0] == "some").then(|| address(fields[1]));
        let kept = select_vault_summaries(&cache, leader.as_ref(), fields[2].parse().unwrap());
        let expected: Vec<VaultSummary> = chosen
            .split_whitespace()
            .map(|i| cache[i.parse::<usize>().unwrap()].clone())
            .collect();
        assert_eq!(kept, expected, "{row}");
    }
}

#[test]
fn startup_build_is_served_until_the_vault_count_changes() {
    // The request path rebuilds through the compute stage whose inner future polls 0x2979c10,
    // and only when the cached record count differs from the vault count: on equal counts
    // `cmp rax, r12` branches to 0x2969615, past compute and update.
    assert!(scalars(CACHE_READ, "inner_poll").contains(&"0x2979c10"));
    assert_eq!(scalars(CACHE_READ, "equal_target"), ["0x2969615"]);
    // Both init futures poll that inner future and pass its Ready vector to the constructor,
    // which stores it as the record vector.
    assert_eq!(
        scalars(CACHE_WRITERS, "inner_poll"),
        ["0x2979c10", "0x2979c10"]
    );
    assert_eq!(
        scalars(CACHE_WRITERS, "constructor_call"),
        ["0x2aed998", "0x2cb8fb8"]
    );
    assert!(scalars(CACHE_WRITERS, "vector")[0]
        .starts_with("[obj + 0x6b0..0x6c8] = the 24 bytes at the rsi argument"));
    // A first request at the startup vault count serves the startup records, even when the
    // vaults' equity has changed since.
    let startup = vec![sample(VaultRelationship::Normal)];
    let mut cache = VaultSummaryCache::from_startup_build(startup.clone());
    assert!(!cache.refresh(1, || unreachable!()));
    assert_eq!(cache.get(None, 0), startup);
    let mut rebuilt = sample(VaultRelationship::Normal);
    rebuilt.tvl = 5.0;
    assert!(cache.refresh(2, || vec![rebuilt.clone(), rebuilt.clone()]));
    assert_eq!(cache.get(None, 0), [rebuilt.clone(), rebuilt]);
    // A cache that started empty would have rebuilt on that first request.
    assert!(VaultSummaryCache::from_startup_build(Vec::new()).refresh(1, Vec::new));
}

// Vault 1 is closed.
fn vault(i: u8, equity: i64) -> VaultSnapshot {
    VaultSnapshot {
        name: format!("v{i}"),
        vault_address: [0xa0 + i; 20],
        leader: [0x01; 20],
        is_closed: i == 1,
        relationship: VaultRelationship::Normal,
        create_time_millis: 7,
        equity,
    }
}

// The record the cache builder makes from `v`.
fn summary_of(v: &VaultSnapshot) -> VaultSummary {
    let source = VaultSummarySource {
        name: &v.name,
        vault_address: v.vault_address,
        leader: v.leader,
        is_closed: v.is_closed,
        relationship: &v.relationship,
        create_time_millis: v.create_time_millis,
    };
    VaultSummary::from_source(&source, v.equity)
}

// The record the cache builder makes from `vault(i, equity)`.
fn built(i: u8, equity: i64) -> VaultSummary {
    summary_of(&vault(i, equity))
}

fn post(api: &mut InfoApiServer, body: &str) -> String {
    let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let response = api.handle_post(local, body.as_bytes(), 0.0);
    assert_eq!(response.status, 200, "{}", response.body);
    response.body
}

fn post_vault_summaries(api: &mut InfoApiServer) -> String {
    post(api, r#"{"type":"vaultSummaries"}"#)
}

#[test]
fn request_serves_the_startup_build_while_the_vault_count_is_unchanged() {
    // 0x29694b4 `cmp rax, r12; je 0x2969615`: rax is the cached record count and r12 the
    // num_vaults result, so an equal count skips compute and update.
    for entry in [
        r#""compare": "cmp rax, r12","#,
        r#""count_register_from_num_vaults_ready": "mov r12, rdx","#,
        r#""equal_target": "0x2969615","#,
    ] {
        assert_eq!(CACHE_READ.matches(entry).count(), 1, "{entry}");
    }
    // num_vaults (0x2a366a0) and the compute stage read one table length, [Q + 0x15a0], and the
    // builder runs once per table entry, copying isClosed (vault +0xb4 to record +0x70) with no
    // branch on it. A closed vault therefore counts and is rebuilt.
    assert_eq!(scalar("table_len"), "5536");
    let closed_copy = "\"dst\": 112,\n    \"field\": \"isClosed\",\n    \"src\": 180\n";
    assert_eq!(CACHE_READ.matches(closed_copy).count(), 1);
    // Startup built two records, the second for the closed vault 1, while each vault's equity
    // was 2.5e6 (tvl 2.5). The same two vaults now hold 7e6.
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 0);
    snap.vault_cache =
        VaultSummaryCache::from_startup_build(vec![built(0, 2_500_000), built(1, 2_500_000)]);
    snap.vaults = Some(vec![vault(0, 7_000_000), vault(1, 7_000_000)]);
    let mut api = InfoApiServer::new(snap);
    let startup = render(&[built(0, 2_500_000), built(1, 2_500_000)]);
    assert_eq!(startup.matches(r#""tvl":"2.5""#).count(), 2);
    assert_eq!(startup.matches(r#""isClosed":true"#).count(), 1);
    // Two vaults, one closed, against two cached records: the startup body is served.
    assert_eq!(post_vault_summaries(&mut api), startup);
    assert_eq!(post_vault_summaries(&mut api), startup);
    // A third vault changes the count: the request rebuilds every vault, the closed one
    // included, from the current equity.
    api.snapshot
        .vaults
        .as_mut()
        .unwrap()
        .push(vault(2, 7_000_000));
    let rebuilt = render(&[
        built(0, 7_000_000),
        built(1, 7_000_000),
        built(2, 7_000_000),
    ]);
    assert_eq!(rebuilt.matches(r#""tvl":"7.0""#).count(), 3);
    assert_eq!(rebuilt.matches(r#""isClosed":true"#).count(), 1);
    assert_eq!(post_vault_summaries(&mut api), rebuilt);
    // The rebuilt records then stay while the count stays, whatever the equity.
    api.snapshot.vaults.as_mut().unwrap()[0].equity = 1;
    assert_eq!(post_vault_summaries(&mut api), rebuilt);
}

#[test]
fn request_selects_by_the_requested_leader_or_the_wall_clock_cutoff() {
    // 0x2969372..0x296937e copies the request's Option<[u8; 20]> to future +0x26 (38), the
    // filter's leader argument; tag 1 compares only the leader bytes.
    assert_eq!(scalar("request_copy_offset"), "38");
    assert_eq!(scalar("leader_some_tag"), "1");
    assert_eq!(scalar("leader_match_skips_cutoff"), "true");
    // The leader-less cutoff comes from the wall clock read at 0x2969618 (GOT 0x64e0990 ->
    // 0x1629690, which calls clock_gettime), not from the exchange time.
    assert_eq!(scalar("got"), "0x64e0990");
    assert_eq!(scalar("function"), "0x1629690");
    assert_eq!(scalar("symbol"), "clock_gettime");
    let leader_a = [0x0a; 20];
    let leader_b = [0x0b; 20];
    let now = 10_000_000;
    let cutoff = now - RECENT_CREATION_WINDOW_MILLIS;
    // (leader, creation millis, closed): before the cutoff, at it, one below it, after it, and
    // after the wall clock itself.
    let table: Vec<VaultSnapshot> = [
        (leader_a, 7, false),
        (leader_b, cutoff, true),
        (leader_a, cutoff - 1, false),
        (leader_b, now - 1, false),
        (leader_a, now + 5_000_000, false),
    ]
    .into_iter()
    .enumerate()
    .map(
        |(i, (leader, create_time_millis, is_closed))| VaultSnapshot {
            leader,
            create_time_millis,
            is_closed,
            ..vault(i as u8, 1_000_000 * (i as i64 + 1))
        },
    )
    .collect();
    let pick = |rows: &[usize]| {
        render(
            &rows
                .iter()
                .map(|&i| summary_of(&table[i]))
                .collect::<Vec<_>>(),
        )
    };
    // The exchange time differs from the wall clock: its cutoff would keep only vault 4.
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 2 * now);
    snap.vault_now_ms = now;
    snap.vaults = Some(table.clone());
    let mut api = InfoApiServer::new(snap);
    // Without a leader (absent or null), records created at or after now - 7_200_000 are kept,
    // the closed vault 1 included.
    let recent = pick(&[1, 3, 4]);
    assert_eq!(post_vault_summaries(&mut api), recent);
    assert_eq!(api.snapshot.vault_cache.len(), table.len());
    assert_eq!(
        post(&mut api, r#"{"type":"vaultSummaries","leader":null}"#),
        recent
    );
    // With a leader, every record of that leader is kept, whatever its creation time.
    let request = |leader: [u8; 20]| {
        let hex: String = leader.iter().map(|b| format!("{b:02x}")).collect();
        format!(r#"{{"type":"vaultSummaries","leader":"0x{hex}"}}"#)
    };
    assert_eq!(post(&mut api, &request(leader_a)), pick(&[0, 2, 4]));
    assert_eq!(post(&mut api, &request(leader_b)), pick(&[1, 3]));
    assert_eq!(post(&mut api, &request([0x0c; 20])), "[]");
}
