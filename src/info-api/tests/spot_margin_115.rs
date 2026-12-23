// SPDX-License-Identifier: MIT
//! Node #115 spot reader 0x296a390 and writer 0x2f0eb30.
//! See RE-012-i3921-pair23-B-spot-queries for the flag and field checks.

use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::response::spot::{BalanceReply, EvmEscrowReply, SpotStateReply};
use std::net::{IpAddr, Ipv4Addr};

const OWNER: [u8; 20] = [0x42; 20];

fn query(server: &mut InfoApiServer, user: u8, suffix: &str, status: u16) -> String {
    let body = format!(
        r#"{{"type":"spotClearinghouseState","user":"0x{}"{suffix}}}"#,
        format!("{user:02x}").repeat(20)
    );
    let response = server.handle_post(IpAddr::V4(Ipv4Addr::LOCALHOST), body.as_bytes(), 0.001);
    assert_eq!(response.status, status);
    response.body
}

fn fixture(enabled: bool) -> InfoApiServer {
    let mut snapshot = InfoStateSnapshot::new(ChainName::Mainnet, 1, 1);
    snapshot.spot_states.insert(
        OWNER,
        SpotStateReply {
            portfolio_margin_enabled: enabled,
            portfolio_margin_ratio: Some("0.25".into()),
            token_to_portfolio_borrow_ratio: Some([(3, "0.1".into())].into()),
            token_to_portfolio_supply_ratio: Some(Default::default()),
            token_to_available_after_maintenance: Some([(1, "5.0".into())].into()),
            ..SpotStateReply::default()
        },
    );
    InfoApiServer::new(snapshot)
}

const SKIP: &str = r#","ignorePortfolioMargin":true"#;

#[test]
fn ignore_skips_four_fields_but_does_not_change_the_account_mode() {
    for (enabled, flag) in [(false, ""), (true, r#""portfolioMarginEnabled":true,"#)] {
        let mut server = fixture(enabled);
        let plain = format!(r#"{{{flag}"balances":[]}}"#);
        let full = format!(
            r#"{{{flag}"balances":[],"portfolioMarginRatio":"0.25","tokenToPortfolioBorrowRatio":[[3,"0.1"]],"tokenToPortfolioSupplyRatio":[],"tokenToAvailableAfterMaintenance":[[1,"5.0"]]}}"#
        );
        assert_eq!(query(&mut server, 0x42, "", 200), full);
        assert_eq!(query(&mut server, 0x42, SKIP, 200), plain);
        assert_eq!(
            query(&mut server, 0x42, r#","ignorePortfolioMargin":false"#, 200),
            full
        );
        assert_eq!(query(&mut server, 0x41, SKIP, 200), r#"{"balances":[]}"#);
        query(&mut server, 0x42, r#","ignorePortfolioMargin":"true""#, 422);
    }
}

#[test]
fn shared_rows_and_escrows_survive_the_bypass() {
    let mut server = fixture(true);
    let state = server.snapshot.spot_states.get_mut(&OWNER).unwrap();
    state.balances.push(BalanceReply {
        coin: "USDC".into(),
        token: Some(0),
        total: "10.0".into(),
        hold: "1.0".into(),
        entry_ntl: "0.0".into(),
        ..Default::default()
    });
    state.evm_escrows.push(EvmEscrowReply {
        coin: "ETH".into(),
        token: 2,
        total: "1.5".into(),
    });
    assert_eq!(
        query(&mut server, 0x42, SKIP, 200),
        r#"{"portfolioMarginEnabled":true,"balances":[{"coin":"USDC","token":0,"total":"10.0","hold":"1.0","entryNtl":"0.0"}],"evmEscrows":[{"coin":"ETH","token":2,"total":"1.5"}]}"#
    );
}

#[test]
fn bypass_uses_precalculation_rows_including_an_explicit_empty_list() {
    let mut server = fixture(false);
    let row = BalanceReply {
        coin: "USDC".into(),
        token: Some(0),
        total: "6.0".into(),
        hold: "1.0".into(),
        entry_ntl: "0.0".into(),
        ..Default::default()
    };
    let mut enriched = row.clone();
    enriched.borrowed = Some("3.0".into());
    server
        .snapshot
        .spot_states
        .get_mut(&OWNER)
        .unwrap()
        .balances
        .push(enriched);
    server
        .snapshot
        .spot_balances_without_margin
        .insert(OWNER, vec![row]);
    assert_eq!(
        query(&mut server, 0x42, SKIP, 200),
        r#"{"balances":[{"coin":"USDC","token":0,"total":"6.0","hold":"1.0","entryNtl":"0.0"}]}"#
    );
    server
        .snapshot
        .spot_balances_without_margin
        .insert(OWNER, vec![]);
    assert_eq!(query(&mut server, 0x42, SKIP, 200), r#"{"balances":[]}"#);
    assert_eq!(
        query(&mut server, 0x42, "", 200),
        r#"{"balances":[{"coin":"USDC","token":0,"total":"6.0","hold":"1.0","entryNtl":"0.0","borrowed":"3.0"}],"portfolioMarginRatio":"0.25","tokenToPortfolioBorrowRatio":[[3,"0.1"]],"tokenToPortfolioSupplyRatio":[],"tokenToAvailableAfterMaintenance":[[1,"5.0"]]}"#
    );
}

#[test]
fn a_present_flag_requires_a_boolean_before_charging_the_request() {
    use info_api::router::{InfoHttpRouter, InfoRequestRateLimiter};
    let mut router = InfoHttpRouter::new(fixture(true), InfoRequestRateLimiter::new(2, 60_000));
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    for invalid in ["null", "1", r#""true""#, "{}", "[]"] {
        let request = format!(
            r#"{{"type":"spotClearinghouseState","user":"0x{}","ignorePortfolioMargin":{invalid}}}"#,
            "42".repeat(20)
        );
        let response = router.route("POST", "/info", peer, request.as_bytes(), 1_000, 0.0);
        assert_eq!(response.status, 422, "{invalid}");
        assert_eq!(
            response.body,
            "Failed to deserialize the JSON body into the target type"
        );
        assert_eq!(router.rate_limiter.used_weight(peer, 1_000), 0);
    }
    let request = format!(
        r#"{{"type":"spotClearinghouseState","user":"0x{}","ignorePortfolio\u004dargin":true}}"#,
        "42".repeat(20)
    );
    let response = router.route("POST", "/info", peer, request.as_bytes(), 1_000, 0.0);
    assert_eq!(response.status, 200);
    assert_eq!(
        response.body,
        r#"{"portfolioMarginEnabled":true,"balances":[]}"#
    );
    assert_eq!(router.rate_limiter.used_weight(peer, 1_000), 2);
}

#[test]
fn duplicate_decoded_flags_fail_deserialization_only_in_their_own_object() {
    let mut server = fixture(true);
    let duplicate = r#","ignorePortfolioMargin":false,"ignorePortfolio\u004dargin":true"#;
    assert_eq!(
        query(&mut server, 0x42, duplicate, 422),
        "Failed to deserialize the JSON body into the target type"
    );
    let nested = r#","extra":{"ignorePortfolioMargin":false},"ignorePortfolioMargin":true"#;
    assert_eq!(
        query(&mut server, 0x42, nested, 200),
        r#"{"portfolioMarginEnabled":true,"balances":[]}"#
    );
}
