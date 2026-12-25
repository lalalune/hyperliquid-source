//! Compare the info-api `activeAssetData` writer and handler with the #115 replies of arm 13
//! of the reply selector `0x2f00c30` (constructor `0x2eff4f0`, writer `0x2f13e00`). The inputs
//! are the f64 bit patterns the replay put into the payload, so this also compares the info-api
//! amount text (`wire_amount`) with the node's f64 writers.
//! Packet: `research/work-items/RE-015-i3921-active-asset-data-115`.

use std::net::{IpAddr, Ipv4Addr};

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot, PerpMetaEntry};
use info_api::response::extended::{ActiveAssetDataSnapshot, ActiveLeverage};
use info_api::response::wire_amount;

const REPLIES: &str =
    include_str!("../../../research/work-items/RE-015-i3921-active-asset-data-115/replies.tsv");

fn bits(hex: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(hex, 16).unwrap())
}

fn unhex(hex: &str) -> Vec<u8> {
    if hex == "-" {
        return Vec::new();
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

struct Case {
    label: String,
    coin: String,
    user: [u8; 20],
    data: ActiveAssetDataSnapshot,
    node: String,
}

fn pair(field: &str) -> [String; 2] {
    let v: Vec<String> = field.split(' ').map(|h| wire_amount(bits(h))).collect();
    [v[0].clone(), v[1].clone()]
}

fn cases() -> Vec<Case> {
    REPLIES
        .lines()
        .skip(1)
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 10, "{line}");
            let value: u32 = f[3].parse().unwrap();
            let leverage = match f[2] {
                "cross" => ActiveLeverage::Cross { value },
                "isolated" => ActiveLeverage::Isolated {
                    value,
                    raw_usd: wire_amount(bits(f[4])),
                },
                other => panic!("leverage {other}"),
            };
            Case {
                label: f[0].to_string(),
                coin: String::from_utf8(unhex(f[1])).unwrap(),
                user: unhex(f[8]).try_into().unwrap(),
                data: ActiveAssetDataSnapshot {
                    leverage,
                    max_trade_szs: pair(f[5]),
                    available_to_trade: pair(f[6]),
                    mark_px: wire_amount(bits(f[7])),
                },
                node: f[9].to_string(),
            }
        })
        .collect()
}

/// The coin as the node escaped it, reused as the JSON string of the request.
fn escaped_coin(node: &str) -> &str {
    let start = node.find(r#","coin":""#).unwrap() + r#","coin":""#.len();
    let end = node.find(r#"","leverage":"#).unwrap();
    &node[start..end]
}

fn post(snap: InfoStateSnapshot, user: &[u8; 20], coin_json: &str) -> String {
    let mut server = InfoApiServer::new(snap);
    let hex: String = user.iter().map(|b| format!("{b:02x}")).collect();
    let request = format!(r#"{{"type":"activeAssetData","user":"0x{hex}","coin":"{coin_json}"}}"#);
    let out = server.handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), request.as_bytes(), 0.001);
    assert_eq!(out.status, 200, "{}", out.body);
    out.body
}

/// #115 resolves the coin before it writes a reply (`0x2b7ca30`: DEX lookup `0x446af70`, coin
/// lookup `0x421a8b0`), so its DEX must list it.
fn list_coin(snap: &mut InfoStateSnapshot, coin: &str) {
    if let Some((dex, _)) = coin.split_once(':') {
        snap.perp_dexs.push(dex.to_string());
        snap.perp_dex_coins
            .insert(dex.to_string(), vec![coin.to_string()]);
        return;
    }
    snap.perp_universe.push(PerpMetaEntry {
        name: coin.to_string(),
        ..PerpMetaEntry::default()
    });
}

/// Every arm-13 reply equals the info-api writer and the handler, byte for byte.
#[test]
fn node115_active_asset_data_matches_writer_and_handler() {
    let cases = cases();
    assert_eq!(cases.len(), 6);
    for case in &cases {
        assert_eq!(
            case.data.to_json(&case.user, &case.coin),
            case.node,
            "{}",
            case.label
        );
        let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
        list_coin(&mut snap, &case.coin);
        snap.active_asset_data
            .insert((case.user, case.coin.clone()), case.data.clone());
        assert_eq!(
            post(snap, &case.user, escaped_coin(&case.node)),
            case.node,
            "{} (handler)",
            case.label
        );
    }
}

/// The handler's answer for a (user, coin) without stored data is the node's reply for the
/// default payload: cross leverage 1 and "0.0" amounts.
#[test]
fn node115_default_payload_is_the_handler_default() {
    let cases = cases();
    let default = cases.iter().find(|c| c.label == "default").unwrap();
    assert_eq!(default.data, ActiveAssetDataSnapshot::default());
    let mut snap = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    list_coin(&mut snap, "BTC");
    assert_eq!(post(snap, &default.user, "BTC"), default.node);
}
