// SPDX-License-Identifier: MIT
//! Payments, usage and budgets in RE-010-i11358-reserve-weight.
use super::*;
use node115_abci::state::named_checkpoint_typed::decode_named_checkpoint;

const T0: u64 = 1_704_164_645_678;
const START_FILE: &[u8] = include_bytes!(
    "../../../../../research/work-items/RE-012-i11358-state-file-clocks/clocks.rmp"
);
const CASES: &str = include_str!(
    "../../../../../research/work-items/RE-010-i11358-reserve-weight/actions.tsv"
);

fn key(name: &str) -> Address {
    match name {
        "A" => [0x91; 20],
        "B" => [0x23; 20],
        "C" => [0x12; 20],
        "F" => [0x0f; 20],
        "X" => [99; 20],
        _ => panic!("{name}"),
    }
}

/// The main DEX, fee routes and relevant usage words of the synthetic input.
fn start() -> Ledgers {
    let mut ledger = Ledgers::new(ChainName::Testnet);
    let mut file = decode_named_checkpoint(START_FILE).unwrap();
    let ust = &mut file.locus.ust;
    ust.rows.iter_mut().find(|(u, _)| u.0 == key("A")).unwrap().1.r = u64::MAX - 3;
    ledger.replay.load_ust(ust);
    ledger.replay.ensure_ust_row(key("F"));
    ledger.spot_trades.volumes.insert(key("C"), (25_000_050, 1));
    let perps = &mut ledger.perps;
    perps.markets.push(PerpMarket {
        name: "ABC".into(),
        sz_decimals: 2,
        margin_table: 50,
        oracle_px: 50_000,
        mark_px: 50_000,
    });
    let terms = TradeTerms {
        fee_rates: [0.; 2],
        quote_price: 1.25,
        fee_shares: vec![([1; 20], 0.25), ([8; 20], 0.125)],
        fee_remainder: [5; 20],
        max_withdraw_leverage: 7,
    };
    perps.trading = Some(Trading::new(terms, BucketGuard::new(1_000), BucketGuard::new(0)));
    for name in ["A", "B", "C", "F"] {
        perps.balances.insert(key(name), 1_000_000_000_000);
    }
    perps.reserve(key("B"), 28_930_000);
    perps.reserve(key("C"), 960_000);
    ledger
}

fn request(ms: u64, nonce: u64, weight: u64, destination: Option<Address>) -> Vec<u8> {
    let body = L1Action::ReserveRequestWeight { weight, destination }.encode(ContainerMode::Map).unwrap();
    let mut signature = [1; 65];
    signature[64] = 27;
    let signed = SignedAction {
        signature,
        vault_address: None,
        action: &body,
        is_frontend: false,
        nonce,
        expires_after: None,
    };
    encode_payload(ms, &[signed]).unwrap()
}

fn check_usage(ledger: &Ledgers, user: Address, fields: &[&str], line: &str) {
    let [charged, reserved, total, used, cap, surplus] = fields else { panic!("{line}") };
    let row = &ledger.replay;
    assert_eq!(row.has_ust_row(&user), *charged != "-", "{line}");
    let parse = |s: &str| if s == "-" { 0 } else { s.parse::<u64>().unwrap() };
    assert_eq!(row.charged(&user), parse(charged), "{line}");
    assert_eq!(row.reserved(&user), parse(reserved), "{line}");
    let volume = ledger.spot_trades.volumes.get(&user).map_or(0, |v| v.0);
    assert_eq!(volume, parse(total), "{line}");
    let expected = format!(
        r#"{{"cumVlm":"{:?}","nRequestsUsed":{used},"nRequestsCap":{cap},"nRequestsSurplus":{surplus}}}"#,
        volume as f64 / 100.0
    );
    assert_eq!(crate::user_rate_limit::json(volume, row.charged(&user), row.reserved(&user)), expected, "{line}");
}

fn replay(label: &str, expected: u64) {
    let mut ledger = start();
    let mut count = 0;
    for line in CASES.lines() {
        let f: Vec<_> = line.split('\t').collect();
        assert_eq!(f.len(), 25);
        if f[0] != label {
            continue;
        }
        assert_eq!(f[1].parse::<u64>().unwrap(), count);
        let payer = key(f[2]);
        let destination = (f[4] != "-").then(|| key(f[4]));
        let user = destination.unwrap_or(payer);
        let weight = f[3].parse().unwrap();
        let nonce = T0 + 160 + f[5].parse::<u64>().unwrap();
        let bytes = request(T0 + 160 + count, nonce, weight, destination);
        let mut p = plan(&bytes, ChainName::Testnet, &ledger).unwrap().unwrap();
        // Both comparisons start with signer recovery supplied.
        assert_eq!(p.actions.len(), 1);
        p.actions[0].signer = Ok(payer);
        count += 1;
        let reply = p.run(&mut ledger, count).unwrap();
        assert_eq!(reply.len(), 1);
        assert_eq!(state_orders::text(&reply[0]), f[6], "{line}");
        ledger = Ledgers::decode(ChainName::Testnet, &ledger.encode()).unwrap();

        for (account, value) in [payer, user, [1; 20], [8; 20], [5; 20]].into_iter().zip(&f[7..12]) {
            let expected = (*value != "-").then(|| value.parse::<i64>().unwrap());
            assert_eq!(ledger.perps.balances.get(&account).copied(), expected, "{line}");
        }
        let trading = ledger.perps.trading.as_ref().unwrap();
        assert_eq!(trading.fee_value(), f[12].parse::<i64>().unwrap(), "{line}");
        check_usage(&ledger, payer, &f[13..19], line);
        check_usage(&ledger, user, &f[19..25], line);
    }
    assert_eq!(count, expected);
}

#[test]
fn self_and_other_reservations_pay_even_the_zero_fee_routes() {
    replay("spend", 14);
}

#[test]
fn rejected_nonces_and_unknown_destinations_precede_charge_overflow() {
    replay("bounds", 9);
}

#[test]
fn resting_orders_reduce_the_amount_the_payer_can_spend() {
    replay("margin", 6);
}

#[test]
fn legacy_replay_and_sparse_reservations_are_canonical() {
    let mut replay = ReplayLedger::sample();
    let old = replay.encode();
    assert_ne!(old[0], 0xff);
    assert_eq!(ReplayLedger::decode(&mut old.as_slice()).unwrap(), replay);
    replay.set_reserved([7; 20], u64::MAX);
    let extended = replay.encode();
    assert_eq!(extended[0], 0xff);
    assert_eq!(&extended[1..=old.len()], &old);
    assert_eq!(ReplayLedger::decode(&mut extended.as_slice()).unwrap(), replay);
    for end in 1..extended.len() {
        assert!(ReplayLedger::decode(&mut &extended[..end]).is_err(), "{end}");
    }
    let row = ([7u8; 20], 1u64);
    for bad in [vec![], vec![row, row], vec![(row.0, 0)], vec![([3; 20], 1)]] {
        let mut invalid = extended[..=old.len()].to_vec();
        put(&mut invalid, bad);
        assert!(ReplayLedger::decode(&mut invalid.as_slice()).is_err());
    }
    replay.set_reserved([7; 20], 0);
    assert_eq!(replay.encode(), old);
}

#[test]
fn starts_read_reservations_without_enabling_payments_on_incomplete_markets() {
    let file = decode_named_checkpoint(START_FILE).unwrap();
    let ledger = crate::state_start::ledgers(&file, [0; 32]).unwrap();
    let stored = Ledgers::decode(ChainName::Testnet, &ledger.encode()).unwrap();
    assert_eq!(stored.replay.reserved(&[0xf0; 20]), 1 << 32);
    let payload = request(T0 + 100, T0 + 100, 10, None);
    assert!(plan(&payload, ChainName::Testnet, &stored).is_err());
}
