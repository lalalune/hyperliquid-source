//! Differential replay of all 130 live `tools/x86_115.py` emulated node #115
//! vectors (`research/work-items/RE-015-node115-info-api-behavior-emulation/vectors.tsv`)
//! across 13 distinct `#115` `info-api` FDEs against the clean-room `info-api` crate.

use std::path::PathBuf;

use info_api::request::InfoRequestKind;
use info_api::response::extended::{
    deploy_auction_status_json, ActiveLeverage, AssetAnnotationSnapshot,
    DeployAuctionStatusSnapshot, MarginTableSnapshot, MarginTierEntry,
    OutcomeDeployerLimitsSnapshot, PerpDexStatusSnapshot, StakingLinkStatus, UserFeesSnapshot,
    UserRateLimitSnapshot, UserStarDexState, UserStarStateSnapshot,
};
use info_api::response::DelegatorSummary;
use info_api::router::{
    FutureResumeState, PANIC_RESUMED_AFTER_COMPLETION, PANIC_RESUMED_AFTER_PANICKING,
};

fn parse_hex_addr20(hex: &str) -> [u8; 20] {
    assert_eq!(hex.len(), 40);
    let mut out = [0u8; 20];
    for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let s = std::str::from_utf8(chunk).unwrap();
        out[i] = u8::from_str_radix(s, 16).unwrap();
    }
    out
}

/// Minimal JSON string-array parser for our controlled TSV inputs (`["a","b",null,["c","d"]]`).
fn parse_json_str(bytes: &[u8], i: &mut usize) -> String {
    assert_eq!(bytes[*i], b'"');
    *i += 1;
    let mut out = String::new();
    while *i < bytes.len() {
        match bytes[*i] {
            b'"' => {
                *i += 1;
                return out;
            }
            b'\\' => {
                *i += 1;
                match bytes[*i] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    c => out.push(c as char),
                }
                *i += 1;
            }
            c => {
                out.push(c as char);
                *i += 1;
            }
        }
    }
    panic!("unterminated json string");
}

fn parse_opt_str(bytes: &[u8], i: &mut usize) -> Option<String> {
    if bytes[*i..].starts_with(b"null") {
        *i += 4;
        None
    } else {
        Some(parse_json_str(bytes, i))
    }
}

fn parse_u64_token(bytes: &[u8], i: &mut usize) -> u64 {
    let start = *i;
    while *i < bytes.len() && bytes[*i].is_ascii_digit() {
        *i += 1;
    }
    std::str::from_utf8(&bytes[start..*i])
        .unwrap()
        .parse()
        .unwrap()
}

fn parse_ann_input(inp: &str) -> AssetAnnotationSnapshot {
    let b = inp.as_bytes();
    let mut i = 0;
    assert_eq!(b[i], b'[');
    i += 1;
    let category = parse_json_str(b, &mut i);
    assert_eq!(b[i], b',');
    i += 1;
    let description = parse_json_str(b, &mut i);
    assert_eq!(b[i], b',');
    i += 1;
    let display_name = parse_opt_str(b, &mut i);
    assert_eq!(b[i], b',');
    i += 1;
    assert_eq!(b[i], b'[');
    i += 1;
    let mut keywords = Vec::new();
    while b[i] != b']' {
        if !keywords.is_empty() {
            assert_eq!(b[i], b',');
            i += 1;
        }
        keywords.push(parse_json_str(b, &mut i));
    }
    AssetAnnotationSnapshot {
        category,
        description,
        display_name,
        keywords,
    }
}

fn parse_auction_input(inp: &str) -> DeployAuctionStatusSnapshot {
    let b = inp.as_bytes();
    let mut i = 0;
    assert_eq!(b[i], b'[');
    i += 1;
    let start_time_seconds = parse_u64_token(b, &mut i);
    assert_eq!(b[i], b',');
    i += 1;
    let duration_seconds = parse_u64_token(b, &mut i);
    assert_eq!(b[i], b',');
    i += 1;
    let start_gas = parse_json_str(b, &mut i);
    assert_eq!(b[i], b',');
    i += 1;
    let current_gas = parse_opt_str(b, &mut i);
    assert_eq!(b[i], b',');
    i += 1;
    let end_gas = parse_opt_str(b, &mut i);
    DeployAuctionStatusSnapshot {
        start_time_seconds,
        duration_seconds,
        start_gas,
        current_gas,
        end_gas,
    }
}

#[test]
fn replay_all_130_emulated_node115_info_api_vectors() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let tsv_path = manifest_dir.join(
        "../../research/work-items/RE-015-node115-info-api-behavior-emulation/vectors.tsv",
    );
    let raw = std::fs::read_to_string(&tsv_path).expect("read vectors.tsv");
    let mut lines = raw.lines();
    assert_eq!(lines.next(), Some("kind\tfde\tinput\toutput"));

    let mut count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 4, "bad tsv line: {line}");
        let (kind, _fde, inp, expected) = (cols[0], cols[1], cols[2], cols[3]);
        count += 1;

        match kind {
            "visit_str" => {
                let got = match InfoRequestKind::from_wire_name(inp) {
                    Some(k) => format!("OK:{}", k.discriminant()),
                    None => "ERR".to_string(),
                };
                assert_eq!(got, expected, "visit_str mismatch for {inp:?}");
            }
            "future_guard" => {
                let state = match inp {
                    "0" => FutureResumeState::Initial,
                    "1" => FutureResumeState::Completed,
                    "2" => FutureResumeState::Panicked,
                    other => panic!("unexpected state {other}"),
                };
                let got = match state.resume_panic_message() {
                    None => "INNER_CALLED:state=1",
                    Some(msg) if msg == PANIC_RESUMED_AFTER_COMPLETION => "PANIC_COMPLETED:state=1",
                    Some(msg) if msg == PANIC_RESUMED_AFTER_PANICKING => "PANIC_PANICKED:state=2",
                    Some(other) => panic!("unexpected panic message {other}"),
                };
                assert_eq!(got, expected, "future_guard mismatch for state {inp}");
            }
            "outcome_deployer_limits" => {
                let mut parts = inp.split(',');
                let snap = OutcomeDeployerLimitsSnapshot {
                    n_daily_outcomes_remaining: parts.next().unwrap().parse().unwrap(),
                    n_active_outcomes_remaining: parts.next().unwrap().parse().unwrap(),
                };
                assert_eq!(snap.to_json(), expected);
            }
            "user_star_dex_state" => {
                let mut parts = inp.split(',');
                let st = UserStarDexState {
                    is_reduce_only: parts.next().unwrap() == "1",
                    is_backstop_liquidator_deposit_allowed: parts.next().unwrap() == "1",
                };
                let full = UserStarStateSnapshot {
                    dex_to_state: vec![("".into(), Some(st))],
                }
                .to_json();
                let expected_wrapped = format!(r#"{{"dexToState":[["",{expected}]]}}"#);
                assert_eq!(full, expected_wrapped);
            }
            "perp_dex_status" => {
                let snap = PerpDexStatusSnapshot {
                    total_net_deposit: inp.to_string(),
                };
                assert_eq!(snap.to_json(), expected);
            }
            "user_rate_limit" => {
                let mut parts = inp.split(',');
                let snap = UserRateLimitSnapshot {
                    cum_vlm: parts.next().unwrap().to_string(),
                    n_requests_used: parts.next().unwrap().parse().unwrap(),
                    n_requests_cap: parts.next().unwrap().parse().unwrap(),
                    n_requests_surplus: parts.next().unwrap().parse().unwrap(),
                };
                assert_eq!(snap.to_json(), expected);
            }
            "delegator_summary" => {
                let mut parts = inp.split(',');
                let summary = DelegatorSummary {
                    delegated: parts.next().unwrap().parse().unwrap(),
                    undelegated: parts.next().unwrap().parse().unwrap(),
                    total_pending_withdrawal: parts.next().unwrap().parse().unwrap(),
                    n_pending_withdrawals: parts.next().unwrap().parse().unwrap(),
                };
                let mut buf = Vec::new();
                summary.write_json(&mut buf).unwrap();
                assert_eq!(String::from_utf8(buf).unwrap(), expected);
            }
            "active_leverage" => {
                let mut parts = inp.split(',');
                let tag = parts.next().unwrap();
                let value: u32 = parts.next().unwrap().parse().unwrap();
                let raw_usd = parts.next().unwrap().to_string();
                let lev = match tag {
                    "cross" => ActiveLeverage::Cross { value },
                    "isolated" => ActiveLeverage::Isolated { value, raw_usd },
                    other => panic!("unknown leverage tag {other}"),
                };
                let mut out = String::new();
                lev.write_json(&mut out);
                assert_eq!(out, expected);
            }
            "staking_link_status" => {
                let mut parts = inp.split(',');
                let tag = parts.next().unwrap();
                let addr = parse_hex_addr20(parts.next().unwrap());
                let link = match tag {
                    "requested" => StakingLinkStatus::Requested { staking_user: addr },
                    "tradingUser" => StakingLinkStatus::TradingUser { staking_user: addr },
                    "stakingUser" => StakingLinkStatus::StakingUser { trading_user: addr },
                    other => panic!("unknown staking_link tag {other}"),
                };
                let fees = UserFeesSnapshot {
                    staking_link: Some(link),
                    ..Default::default()
                };
                let json = fees.to_json();
                let needle = format!(r#""stakingLink":{expected}"#);
                assert!(json.contains(&needle), "expected {needle} in {json}");
            }
            "asset_annotation" => {
                let ann = parse_ann_input(inp);
                let mut out = String::new();
                ann.write_full_json(&mut out);
                assert_eq!(out, expected);
            }
            "concise_annotation" => {
                let ann = parse_ann_input(inp);
                let mut out = String::new();
                ann.write_concise_json(&mut out);
                assert_eq!(out, expected);
            }
            "deploy_auction_status" => {
                let auc = parse_auction_input(inp);
                assert_eq!(deploy_auction_status_json(Some(&auc)), expected);
            }
            "margin_tier" => {
                let mut parts = inp.split(',');
                let lower_bound = parts.next().unwrap().to_string();
                let max_leverage: u8 = parts.next().unwrap().parse().unwrap();
                let tbl = MarginTableSnapshot {
                    description: String::new(),
                    margin_tiers: vec![MarginTierEntry {
                        lower_bound,
                        max_leverage,
                    }],
                };
                assert_eq!(
                    tbl.to_json(),
                    format!(r#"{{"description":"","marginTiers":[{expected}]}}"#)
                );
            }
            other => panic!("unknown vector kind: {other}"),
        }
    }

    assert_eq!(count, 130, "expected all 130 emulated #115 vectors");
}
