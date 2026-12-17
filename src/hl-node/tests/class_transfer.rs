//! `usdClassTransfer` between the spot and the perpetual balance, and `usdSend`
//! from one perpetual balance to another.

use std::fs;
use std::path::PathBuf;

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::{ContainerMode, DataMode, SignedAction, UserAction, UserSignedAction};
use clearinghouse::margin_user_state::MarginTier;
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use exchange::perp_trade_limits::TradeTier;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{EngineError, NodeBlock, NodeEngine, format_hex_20};
use hl_node::perp_ledger::PerpMarket;
use node115_consensus::verification_primitives;

const NOW: u64 = 1_735_689_600_000;
const APPLIED: ActionResult = ActionResult::Applied;

fn rejected(tag: u16) -> ActionResult {
    ActionResult::Rejected(tag)
}

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-class-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Self(dir)
    }
    fn open(&self) -> NodeEngine {
        NodeEngine::open_or_restore(ChainName::Testnet, &self.0).unwrap()
    }
    /// USDC, and one market at 1 USD with 10x leverage.
    fn start(&self) -> NodeEngine {
        let mut engine = self.open();
        engine.register_spot_token(SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 });
        let mut perps = engine.perps_mut();
        perps.markets.push(PerpMarket {
            name: "ABC".into(),
            sz_decimals: 2,
            margin_table: 50,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        let margin = MarginTier { lower_bound: 0, max_leverage: 10, maintenance_deduction: 0 };
        perps.margin_tables.insert(50, vec![TradeTier { margin, cap: None }]);
        perps.price_band = 0.25;
        drop(perps);
        engine
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// There is no private key here. The signature is the same for each body, and
/// recovers to another address for each.
fn signed(action: &[u8], nonce: u64) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction {
        signature,
        vault_address: None,
        action,
        is_frontend: false,
        nonce,
        expires_after: None,
    }
}

fn signer(record: &SignedAction<'_>) -> Address {
    record.recover_named_signer(ChainSelector::Testnet, &verification_primitives().curve).unwrap()
}

fn transfer(amount: &str, to_perp: bool, nonce: u64) -> Vec<u8> {
    encode(UserAction::UsdClassTransfer { amount, to_perp, nonce })
}

fn send(to: &Address, amount: &str, time: u64) -> Vec<u8> {
    encode(UserAction::UsdSend { destination: &format_hex_20(to), amount, time })
}

fn encode(action: UserAction<'_>) -> Vec<u8> {
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    UserSignedAction { signature_chain_id_le, chain: ChainSelector::Testnet, action }
        .encode(ContainerMode::Map, DataMode::Binary)
        .unwrap()
}

fn run(engine: &mut NodeEngine, body: &[u8], nonce: u64) -> Result<ActionResult, EngineError> {
    let height = engine.latest_height() + 1;
    let tx_payload = encode_payload(NOW, &[signed(body, nonce)]).unwrap();
    engine.apply_block(NodeBlock {
        height,
        round: height,
        proposer_id: 0,
        tx_payload,
        evm_kvs_writes: vec![],
    })?;
    Ok(engine.last_action_results()[0].clone())
}

/// The spot total and the perpetual balance.
fn balances(engine: &mut NodeEngine, user: &Address) -> (Option<u64>, Option<i64>) {
    let spot = engine.spot_user_balances(user).first().map(|(_, balance)| balance.total);
    (spot, engine.perps_mut().balances.get(user).copied())
}

#[test]
fn usdc_moves_both_ways_and_survives_a_restart() {
    let dir = Dir::new("both");
    let mut engine = dir.start();
    // Spot has eight decimals and the perpetual side six.
    let body = transfer("2.5", true, NOW);
    let user = signer(&signed(&body, NOW));
    engine.credit_spot_user_balance(user, 0, 1_000_000_007).unwrap();
    assert_eq!(run(&mut engine, &body, NOW).unwrap(), APPLIED);
    assert_eq!(balances(&mut engine, &user), (Some(750_000_007), Some(2_500_000)));

    let body = transfer("0.000001", false, NOW + 1);
    let other = signer(&signed(&body, NOW + 1));
    engine.perps_mut().balances.insert(other, 1);
    assert_eq!(run(&mut engine, &body, NOW + 1).unwrap(), APPLIED);
    assert_eq!(balances(&mut engine, &other), (Some(100), Some(0)));

    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let mut engine = dir.open();
    assert_eq!(engine.abci_state_root(), root);
    assert_eq!(balances(&mut engine, &user), (Some(750_000_007), Some(2_500_000)));
    // The nonce is in the checkpoint, so the same action does not run again.
    assert_ne!(run(&mut engine, &transfer("2.5", true, NOW), NOW).unwrap(), APPLIED);
    assert_eq!(balances(&mut engine, &user), (Some(750_000_007), Some(2_500_000)));
}

#[test]
fn transfers_are_refused_with_the_tags_of_node_115() {
    let dir = Dir::new("tags");
    let mut engine = dir.start();
    let mut nonce = NOW;
    let mut attempt = |amount: &str, to_perp: bool, spot: u64, perp: i64| {
        nonce += 1;
        let body = transfer(amount, to_perp, nonce);
        let user = signer(&signed(&body, nonce));
        engine.credit_spot_user_balance(user, 0, spot).unwrap();
        engine.perps_mut().balances.insert(user, perp);
        let result = run(&mut engine, &body, nonce).unwrap();
        let (spot_left, perp_left) = balances(&mut engine, &user);
        let moved = perp_left.unwrap() - perp;
        assert_eq!(spot_left.unwrap() as i64 - spot as i64, -moved * 100);
        assert!(result == APPLIED || moved == 0);
        (result, moved)
    };
    assert_eq!(attempt("1", true, 100_000_000, 0), (APPLIED, 1_000_000));
    assert_eq!(attempt("1", true, 99_999_999, 0), (rejected(0x106), 0));
    assert_eq!(attempt("1", false, 0, 1_000_000), (APPLIED, -1_000_000));
    assert_eq!(attempt("1", false, 0, 999_999), (rejected(0x34), 0));
    assert_eq!(attempt("1", false, 0, -1), (rejected(0x34), 0));
    // Half of the last place goes to the even neighbour.
    assert_eq!(attempt("0.0000005", true, 100, 0), (APPLIED, 0));
    assert_eq!(attempt("0.0000015", true, 1_000, 0), (APPLIED, 2));
    assert_eq!(attempt("", true, 1_000, 0), (rejected(0x146), 0));
    assert_eq!(attempt("x", true, 1_000, 0), (rejected(0xb0), 0));
    assert_eq!(attempt(&"1".repeat(101), true, 1_000, 0), (rejected(0x158), 0));
    // No account has sub-accounts here.
    let child = format!("0.000001 subaccount:0x{}", "ab".repeat(20));
    assert_eq!(attempt(&child, true, 1_000, 0), (rejected(0xeb), 0));
    assert_eq!(attempt("1 subaccount:0xab", true, 1_000, 0), (rejected(0xbb), 0));
}

#[test]
fn a_state_without_a_market_takes_no_transfer() {
    let dir = Dir::new("no-market");
    let mut engine = dir.open();
    let refused = |engine: &mut NodeEngine, body: &[u8], name: &str| {
        let root = engine.abci_state_root();
        let error = run(engine, body, NOW).unwrap_err();
        assert_eq!(error.to_string(), format!("block refused: action 0: {name} is not implemented"));
        assert_eq!((engine.latest_height(), engine.abci_state_root()), (0, root));
    };
    refused(&mut engine, &transfer("1", true, NOW), "usdClassTransfer");
    // A send needs a market and a token.
    engine.register_spot_token(SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 });
    refused(&mut engine, &send(&[9; 20], "1", NOW), "usdSend");
    let listed = Dir::new("listed");
    let markets = listed.start().perps().markets.clone();
    let dir = Dir::new("no-token");
    let mut engine = dir.open();
    engine.perps_mut().markets = markets;
    refused(&mut engine, &send(&[9; 20], "1", NOW), "usdSend");
}

#[test]
fn a_send_is_in_the_checkpoint_with_its_time() {
    const TO: Address = [9; 20];
    let dir = Dir::new("send");
    let mut engine = dir.start();
    engine.credit_spot_user_balance(TO, 0, 1).unwrap();
    let body = send(&TO, "2.5", NOW);
    let user = signer(&signed(&body, NOW));
    engine.perps_mut().balances.insert(user, 3_000_000);
    assert_eq!(run(&mut engine, &body, NOW).unwrap(), APPLIED);
    assert_eq!(balances(&mut engine, &user), (None, Some(500_000)));
    assert_eq!(balances(&mut engine, &TO), (Some(1), Some(2_500_000)));

    let root = engine.abci_state_root();
    let file = fs::read(engine.persist_checkpoint().unwrap().join("ledgers.bin")).unwrap();
    assert!(file.ends_with(&(NOW * 1_000).to_le_bytes()));
    drop(engine);
    let mut engine = dir.open();
    assert_eq!(engine.abci_state_root(), root);
    assert_eq!(balances(&mut engine, &TO), (Some(1), Some(2_500_000)));
}

#[test]
fn a_block_with_a_send_to_a_new_account_is_refused() {
    let dir = Dir::new("new-account");
    let mut engine = dir.start();
    let body = send(&[9; 20], "2.5", NOW);
    let user = signer(&signed(&body, NOW));
    engine.perps_mut().balances.insert(user, 3_000_000);
    let root = engine.abci_state_root();
    let error = run(&mut engine, &body, NOW).unwrap_err().to_string();
    assert_eq!(error, "block refused: action 0: the fee for a new account is not implemented");
    assert_eq!((engine.latest_height(), engine.abci_state_root()), (0, root));
    assert_eq!(balances(&mut engine, &user), (None, Some(3_000_000)));
    // Too little for the fee is a decision of #115, and the block goes on.
    let body = send(&[9; 20], "1", NOW);
    assert_eq!(run(&mut engine, &body, NOW).unwrap(), rejected(0x5e));
}
