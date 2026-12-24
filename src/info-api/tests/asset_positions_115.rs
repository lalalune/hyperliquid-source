//! Compare the info-api `clearinghouseState` writer and handler with the #115 replies of arm 8
//! of the reply selector `0x2f00c30` on clearinghouse values that hold positions. The node's
//! sequence writer `0x2ec8ab0` walks 144-byte rows (`0x2ee20a0` -> `0x2ec9e60` -> `0x2f06b30`).
//! The inputs are the f64 bit patterns the replay put into the rows, so this also compares the
//! info-api amount text (`wire_amount`) with the node's f64 field writer `0x2ebfd30`.
//! Packet: `research/work-items/RE-015-i3921-asset-positions-115`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot, PerpClearinghouseSummary};
use info_api::position::PositionValues;
use info_api::response::extended::{
    clearinghouse_state_json, ActiveLeverage, AssetPositionSnapshot, ClearinghouseStateReply,
    MarginSummaryReply,
};
use info_api::response::wire_amount;

const REPLIES: &str =
    include_str!("../../../research/work-items/RE-015-i3921-asset-positions-115/replies.tsv");
const POSITIONS: &str =
    include_str!("../../../research/work-items/RE-015-i3921-asset-positions-115/positions.tsv");

fn bits(hex: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(hex, 16).unwrap())
}

fn opt(hex: &str) -> Option<f64> {
    (hex != "-").then(|| bits(hex))
}

fn unhex(hex: &str) -> String {
    if hex == "-" {
        return String::new();
    }
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    String::from_utf8(bytes).unwrap()
}

fn positions() -> BTreeMap<String, Vec<AssetPositionSnapshot>> {
    let mut out: BTreeMap<String, Vec<AssetPositionSnapshot>> = BTreeMap::new();
    for line in POSITIONS.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 17, "{line}");
        let rows = out.entry(f[0].to_string()).or_default();
        assert_eq!(f[1].parse::<usize>().unwrap(), rows.len());
        let value: u32 = f[5].parse().unwrap();
        let leverage = match f[4] {
            "cross" => ActiveLeverage::Cross { value },
            "isolated" => ActiveLeverage::Isolated {
                value,
                raw_usd: wire_amount(bits(f[6])),
            },
            other => panic!("leverage {other}"),
        };
        rows.push(AssetPositionSnapshot {
            coin: unhex(f[2]),
            values: PositionValues {
                signed_size: bits(f[3]),
                position_value: bits(f[8]),
                unrealized_pnl: bits(f[9]),
                entry_price: opt(f[7]),
            },
            leverage,
            return_on_equity: bits(f[10]),
            liquidation_price: opt(f[11]),
            margin_used: bits(f[12]),
            max_leverage: f[13].parse().unwrap(),
            funding_all_time: bits(f[14]),
            funding_since_open: bits(f[15]),
            funding_since_change: bits(f[16]),
        });
    }
    out
}

struct Case {
    label: String,
    reply: ClearinghouseStateReply,
    node: String,
}

fn margin(v: &[f64]) -> MarginSummaryReply {
    MarginSummaryReply {
        account_value: wire_amount(v[0]),
        total_ntl_pos: wire_amount(v[1]),
        total_raw_usd: wire_amount(v[2]),
        total_margin_used: wire_amount(v[3]),
    }
}

fn cases() -> Vec<Case> {
    let mut rows = positions();
    REPLIES
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 5, "{line}");
            let floats: Vec<f64> = f[1].split(' ').map(bits).collect();
            assert_eq!(floats.len(), 10);
            let asset_positions = rows.remove(f[0]).unwrap_or_default();
            assert_eq!(
                asset_positions.len(),
                f[3].parse::<usize>().unwrap(),
                "{}",
                f[0]
            );
            Case {
                label: f[0].to_string(),
                reply: ClearinghouseStateReply {
                    margin_summary: margin(&floats[0..4]),
                    cross_margin_summary: margin(&floats[4..8]),
                    cross_maintenance_margin_used: wire_amount(floats[8]),
                    withdrawable: wire_amount(floats[9]),
                    asset_positions,
                    time: f[2].parse().unwrap(),
                },
                node: f[4].to_string(),
            }
        })
        .collect()
}

const OWNER: [u8; 20] = [0x42; 20];

fn handler_reply(reply: &ClearinghouseStateReply, dex: &str) -> String {
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snap.perp_dexs = vec![String::new(), "xyz".into()];
    snap.clearinghouse_states.insert(
        OWNER,
        PerpClearinghouseSummary {
            margin_summary: reply.margin_summary.clone(),
            cross_margin_summary: reply.cross_margin_summary.clone(),
            cross_maintenance_margin_used: reply.cross_maintenance_margin_used.clone(),
            withdrawable: reply.withdrawable.clone(),
            time: reply.time,
        },
    );
    snap.asset_positions
        .insert(OWNER, reply.asset_positions.clone());
    snap.dex_clearinghouse_states
        .insert("xyz".into(), [(OWNER, reply.clone())].into());
    let mut server = InfoApiServer::new(snap);
    let request = format!(
        r#"{{"type":"clearinghouseState","user":"0x{}","dex":"{dex}"}}"#,
        "42".repeat(20)
    );
    let out = server.handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), request.as_bytes(), 0.001);
    assert_eq!(out.status, 200, "{}", out.body);
    out.body
}

/// Every arm-8 reply with positions equals the info-api writer and the handler, byte for byte.
#[test]
fn node115_clearinghouse_positions_match_writer_and_handler() {
    let cases = cases();
    assert_eq!(cases.len(), 9);
    let mut compared = 0;
    let mut rows = 0;
    for case in cases.iter().filter(|c| c.label != "flat") {
        assert_eq!(
            clearinghouse_state_json(&case.reply),
            case.node,
            "{}",
            case.label
        );
        // Only the nonfinite vector is from a named DEX (xyz:PURR).
        // Query its registry row to compare the original arm-8 bytes.
        let dex = if case.label == "nonfinite" {
            assert_eq!(case.reply.asset_positions[0].coin, "xyz:PURR");
            let mut empty = case.reply.clone();
            empty.asset_positions.clear();
            assert_eq!(handler_reply(&case.reply, ""), clearinghouse_state_json(&empty));
            "xyz"
        } else {
            ""
        };
        assert_eq!(
            handler_reply(&case.reply, dex),
            case.node,
            "{} (handler)",
            case.label
        );
        compared += 1;
        rows += case.reply.asset_positions.len();
    }
    assert_eq!((compared, rows), (8, 13));
}

/// The node's sequence writer `0x2ec8ab0` writes every row it is given, a `szi` 0.0 row too.
/// The info-api writer drops flat rows (it folds the producer's flat filter at `0x2c7fd9d`
/// into `asset_positions_json`), so for rows the node's writer never receives from that
/// producer the answer equals the node reply without the flat row, and differs from the reply
/// the writer gives when the flat row is present.
#[test]
fn node115_flat_row_is_written_by_the_node_writer_and_dropped_by_info_api() {
    let cases = cases();
    let flat = cases.iter().find(|c| c.label == "flat").unwrap();
    let dropped = cases.iter().find(|c| c.label == "flat-dropped").unwrap();
    assert!(flat.node.contains(r#""szi":"0.0""#));
    assert_eq!(flat.reply.asset_positions.len(), 3);
    assert_eq!(clearinghouse_state_json(&flat.reply), dropped.node);
    assert_ne!(clearinghouse_state_json(&flat.reply), flat.node);
}

/// Each case's reply is distinct, so a writer that ignored a row or field would be caught.
#[test]
fn node115_position_vectors_cover_both_leverage_kinds_and_null_prices() {
    let cases = cases();
    let all: Vec<&AssetPositionSnapshot> = cases
        .iter()
        .flat_map(|c| c.reply.asset_positions.iter())
        .collect();
    assert!(all
        .iter()
        .any(|p| matches!(p.leverage, ActiveLeverage::Cross { .. })));
    assert!(all
        .iter()
        .any(|p| matches!(p.leverage, ActiveLeverage::Isolated { .. })));
    assert!(all.iter().any(|p| p.values.entry_price.is_none()));
    assert!(all.iter().any(|p| p.liquidation_price.is_none()));
    assert!(all.iter().any(|p| p.max_leverage == 255));
    assert!(all.iter().any(|p| p.values.unrealized_pnl.is_nan()));
    let mut seen = std::collections::BTreeSet::new();
    assert!(cases.iter().all(|c| seen.insert(c.node.clone())));
}
