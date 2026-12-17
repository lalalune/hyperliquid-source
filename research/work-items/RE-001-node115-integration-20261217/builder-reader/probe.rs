//! Temporary integration test using the independent fixture emitted by verify.py.
use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
};

fn decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn decoded_reader_queries() {
    let path = std::env::var_os("APPROVAL_CASES").unwrap();
    let input = std::fs::read_to_string(path).unwrap();
    let mut pages = BTreeMap::new();
    let mut owners = Vec::new();
    let mut queries = Vec::new();
    for line in input.lines() {
        let row: Vec<_> = line.split('\t').collect();
        match row.as_slice() {
            ["m", ptr, bytes] => {
                let ptr = u64::from_str_radix(ptr, 16).unwrap();
                assert!(pages.insert(ptr, decode(bytes)).is_none());
            }
            ["q", user, builder, expected] => {
                let req = if *builder == "-" {
                    owners.push(decode(user).try_into().unwrap());
                    format!(r#"{{"type":"approvedBuilders","user":"0x{user}"}}"#)
                } else {
                    format!(
                        r#"{{"type":"maxBuilderFee","user":"0x{user}","builder":"0x{builder}"}}"#
                    )
                };
                queries.push((req, *expected));
            }
            _ => panic!("invalid fixture"),
        }
    }
    assert_eq!((pages.len(), owners.len(), queries.len()), (74, 30, 266));
    let mut state = InfoStateSnapshot::new(ChainName::Local, 0, 0);
    state
        .load_builder_approvals(&pages[&1], owners, |ptr| pages.get(&ptr).map(Vec::as_slice))
        .unwrap();
    assert_eq!(state.max_builder_fees.len(), 206);
    let mut api = InfoApiServer::new(state);
    for (req, want) in &queries {
        let response = api.handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), req.as_bytes(), 0.0);
        assert_eq!(response.status, 200, "{req}");
        assert_eq!(response.body, *want, "{req}");
        assert_eq!(api.active_snapshot_readers(), 0);
    }
    println!(
        "pages={} approvals=206 approvedBuilders=30 maxBuilderFee=236 byte_matches={}",
        pages.len(),
        queries.len()
    );
}
