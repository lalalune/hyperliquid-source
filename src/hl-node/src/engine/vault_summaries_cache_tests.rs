//! The #115 vaultSummaries cache: startup build, count-only rebuild, wall-clock window.
//! See RE-012-i11361-vault-summaries.

use super::{NodeEngine, format_hex_20};
use crate::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use crate::ledgers::put;
use crate::perp_ledger::PerpMarket;
use crate::trades::{Held, Trading};
use crate::user_vaults::Vaults;
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotTokenSpec};
use global_constants::ChainName;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

/// 2025-01-01T00:00:00Z, CE day 739,252.
const NOW: u64 = 1_735_689_600_000;
const DAY: i32 = 739_252;
static CLOCK: AtomicU64 = AtomicU64::new(NOW);

fn clock() -> u64 {
    CLOCK.load(Ordering::SeqCst)
}

type Time = (i32, (u32, u32));

/// Vaults in the local checkpoint form: key, leader, name, creation, closed.
fn vaults(rows: &[([u8; 20], [u8; 20], &str, Time, bool)]) -> Vaults {
    let rows: Vec<_> = rows
        .iter()
        .map(|&(key, leader, name, created, closed)| {
            let meta = (leader, (name.to_owned(), String::new()));
            let terms = (Some(created), (0u64, 0u32));
            let followers: Vec<([u8; 20], (u64, (u64, (i64, ([u8; 12], [u8; 12])))))> = Vec::new();
            (key, (meta, (terms, ((closed, (true, false)), followers))))
        })
        .collect();
    let mut data = Vec::new();
    put(&mut data, (rows, None::<Time>));
    Vaults::decode(&mut data.as_slice()).unwrap()
}

const A: [u8; 20] = [0x10; 20];
const B: [u8; 20] = [0x22; 20];
const C: [u8; 20] = [0xc7; 20];
const D: [u8; 20] = [0x23; 20];
const E: [u8; 20] = [0x21; 20];
const L1: [u8; 20] = [0xaf; 20];
const L2: [u8; 20] = [0xb2; 20];
const L3: [u8; 20] = [0xd3; 20];

fn four() -> Vec<([u8; 20], [u8; 20], &'static str, Time, bool)> {
    vec![
        // Exactly at the cutoff, created 22:00 the day before.
        (A, L1, "alpha", (DAY - 1, (79_200, 0)), false),
        // One millisecond before the cutoff.
        (B, L2, "b\"\\\n\u{1f}", (DAY - 1, (79_199, 999_999_999)), false),
        // Closed and created after the clock; the sub-millisecond part is dropped.
        (C, L1, "", (DAY, (1, 999_999)), true),
        // Before the epoch: floored at zero.
        (D, L3, "\u{3a9}", (719_162, (0, 0)), false),
    ]
}

fn record(key: &[u8; 20], leader: &[u8; 20], name: &str, tvl: &str, closed: bool, created: u64) -> String {
    format!(
        r#"{{"name":{name},"vaultAddress":"{}","leader":"{}","tvl":"{tvl}","isClosed":{closed},"relationship":{{"type":"normal"}},"createTimeMillis":{created}}}"#,
        format_hex_20(key),
        format_hex_20(leader),
    )
}

#[test]
fn vault_summaries_follow_the_startup_cache_the_count_rule_and_the_wall_clock() {
    let dir = std::env::temp_dir().join(format!("hl-vault-summaries-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
    engine.ledgers.vaults = vaults(&four());
    engine.ledgers.spot.tokens.push(SpotTokenSpec { name: "USDC".into(), sz_decimals: 2, wei_decimals: 8 });
    // 0x44a9430 adds token zero's total divided by 100: 1_099 adds 10.
    engine.ledgers.spot.user_states.entry(A).or_default().insert(0, SpotBalance { total: 1_099, hold: 0, entry_ntl: 0 });
    let perps = &mut engine.ledgers.perps;
    perps.markets.push(PerpMarket { name: "ABC".into(), sz_decimals: 2, margin_table: 5, oracle_px: 10_000, mark_px: 10_000 });
    perps.trading = Some(Trading::sample());
    for (key, cash) in [(A, 8_765_433), (B, -42), (C, 1_000_000), (D, 2), (E, 7)] {
        perps.balances.insert(key, cash);
    }
    let engine = Arc::new(RwLock::new(engine));
    let config = HttpServerConfig { bind_addr: ([127, 0, 0, 1], 0).into(), serve_info: true, serve_evm_rpc: false };
    CLOCK.store(NOW, Ordering::SeqCst);
    let server = LocalHttpServer::start_with_clock(Arc::clone(&engine), config, clock).unwrap();
    let ask = |leader: &str| {
        let body = format!(r#"{{"type":"vaultSummaries"{leader}}}"#);
        http_post(server.local_addr(), "/info", &body).unwrap()
    };
    let leader = |address: &[u8; 20]| format!(r#","leader":"{}""#, format_hex_20(address));
    let a = record(&A, &L1, r#""alpha""#, "8.765443", false, NOW - 7_200_000);
    let b = record(&B, &L2, r#""b\"\\\n\u001f""#, "-0.000042", false, NOW - 7_200_001);
    let c = record(&C, &L1, r#""""#, "1.0", true, NOW + 1_000);
    let d = record(&D, &L3, "\"\u{3a9}\"", "0.000002", false, 0);

    // Without a leader the creation time must reach now less two hours.
    for body in ["", r#","leader":null"#] {
        let reply = ask(body);
        assert_eq!((reply.status_code, reply.body), (200, format!("[{a},{c}]")));
    }
    // A leader selects by leader alone, closed and old vaults included.
    assert_eq!(ask(&leader(&L1)).body, format!("[{a},{c}]"));
    assert_eq!(ask(&leader(&L2)).body, format!("[{b}]"));
    assert_eq!(ask(&leader(&L3)).body, format!("[{d}]"));
    assert_eq!(ask(&leader(&[0xee; 20])).body, "[]");
    CLOCK.store(NOW + 1, Ordering::SeqCst);
    assert_eq!(ask("").body, format!("[{c}]"));

    // Same count: no rebuild, so tvl stays as built and a position is not valued.
    engine.write().unwrap().perps_mut().balances.insert(A, 9_000_000);
    let held = Held { size: 1, ..Held::default() };
    engine.write().unwrap().perps_mut().trading.as_mut().unwrap().hold(A, 0, held);
    assert_eq!(ask(&leader(&L1)).body, format!("[{a},{c}]"));

    // A fifth vault changes the count. The rebuild values A's position, which
    // this engine refuses, and the refusal holds while the count stays.
    let mut five = four();
    five.push((E, L2, "e", (DAY, (0, 0)), false));
    engine.write().unwrap().ledgers.vaults = vaults(&five);
    assert_eq!(ask(&leader(&L2)).status_code, 500);
    engine.write().unwrap().perps_mut().trading = Some(Trading::sample());
    assert_eq!(ask(&leader(&L2)).status_code, 500);
    server.stop();

    // A restart builds the cache again, from the new cash balance.
    let server = LocalHttpServer::start_with_clock(Arc::clone(&engine), config, clock).unwrap();
    let ask = |leader: &str| {
        let body = format!(r#"{{"type":"vaultSummaries"{leader}}}"#);
        http_post(server.local_addr(), "/info", &body).unwrap()
    };
    let a = record(&A, &L1, r#""alpha""#, "9.00001", false, NOW - 7_200_000);
    let e = record(&E, &L2, r#""e""#, "0.000007", false, NOW);
    assert_eq!(ask(&leader(&L1)).body, format!("[{a},{c}]"));
    assert_eq!(ask(&leader(&L2)).body, format!("[{e},{b}]"));

    // Vaults without a Main clearinghouse panic in #115 (0x2382fa0); here a refusal.
    engine.write().unwrap().ledgers.vaults = vaults(&four());
    engine.write().unwrap().perps_mut().markets.clear();
    assert_eq!(ask("").status_code, 500);
    server.stop();
    drop(engine);
    std::fs::remove_dir_all(dir).unwrap();
}
