//! `usdClassTransfer` between the spot and the perpetual balance, `usdSend`
//! from one perpetual balance to another, and `spotSend` between spot balances.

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

fn spot_send(to: &Address, token: &str, amount: &str) -> Vec<u8> {
    encode(UserAction::SpotSend { destination: &format_hex_20(to), token, amount, time: NOW })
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
    refused(&mut engine, &spot_send(&[9; 20], "USDC", "1"), "spotSend");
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
    assert!(file.windows(8).any(|bytes| bytes == (NOW * 1_000).to_le_bytes()));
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
    assert_eq!(error, "block refused: action 0: a fee without the fee routes of trades");
    assert_eq!((engine.latest_height(), engine.abci_state_root()), (0, root));
    assert_eq!(balances(&mut engine, &user), (None, Some(3_000_000)));
    // Too little for the fee is a decision of #115, and the block goes on.
    let body = send(&[9; 20], "1", NOW);
    assert_eq!(run(&mut engine, &body, NOW).unwrap(), rejected(0x5e));
}

#[test]
fn a_token_moves_between_spot_balances_and_survives_a_restart() {
    const TO: Address = [9; 20];
    const HYPE: &str = "HYPE:0x0d01dc56dcaaca66ad901c959b4011ec";
    const ID: [u8; 16] = 0x0d01dc56dcaaca66ad901c959b4011ec_u128.to_be_bytes();
    let dir = Dir::new("spot-send");
    let mut engine = dir.start();
    engine.register_spot_token(SpotTokenSpec { name: "HYPE".into(), sz_decimals: 2, wei_decimals: 8 });
    engine.credit_spot_user_balance(TO, 0, 1).unwrap();
    let body = spot_send(&TO, HYPE, "1.5");
    let user = signer(&signed(&body, NOW));
    engine.credit_spot_user_balance(user, 1, 200_000_000).unwrap();

    // Without its identifier the engine cannot tell which token is meant.
    let error = run(&mut engine, &body, NOW).unwrap_err().to_string();
    assert_eq!(error, "block refused: action 0: a token without an identifier");
    let before = engine.abci_state_root();
    engine.set_spot_token_id(1, ID);
    assert_ne!(engine.abci_state_root(), before);
    engine.set_spot_token_id(0, [7; 16]);
    assert_eq!(run(&mut engine, &body, NOW).unwrap(), APPLIED);
    let total = |engine: &NodeEngine, user: &Address, token| {
        let rows = engine.spot_user_balances(user);
        rows.iter().find(|(index, _)| *index == token).map(|(_, balance)| (balance.total, balance.hold))
    };
    assert_eq!(total(&engine, &user, 1), Some((50_000_000, 0)));
    assert_eq!(total(&engine, &TO, 1), Some((150_000_000, 0)));

    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let mut engine = dir.open();
    assert_eq!(engine.abci_state_root(), root);
    assert_eq!(total(&engine, &TO, 1), Some((150_000_000, 0)));
    assert_eq!((engine.spot_token_id(0), engine.spot_token_id(1)), ([7; 16], ID));

    // A block that needs the EVM or the fee of a new account changes nothing.
    let mut evm = [0; 20];
    (evm[0], evm[19]) = (0x20, 0);
    for (to, reason) in [
        (evm, "a transfer to the EVM is not implemented"),
        ([8; 20], "the fee for a new account is not implemented"),
    ] {
        let body = spot_send(&to, "USDC", "0");
        let root = engine.abci_state_root();
        let error = run(&mut engine, &body, NOW).unwrap_err().to_string();
        assert_eq!(error, format!("block refused: action 0: {reason}"));
        assert_eq!((engine.latest_height(), engine.abci_state_root()), (1, root));
    }
}

/// RE-004-i3908-quote-token-status: once the engine knows `quote_token_to_status`, a
/// `spotSend` to a new account pays its fee as #115's `0x2bfc4e0`/`0x2bfbe20` do (one whole
/// USDC from the sender), an empty map answers `0x105`, and the map survives a restart.
#[test]
fn a_spot_send_to_a_new_account_pays_its_fee_from_a_known_quote_token() {
    use hl_node::quote_tokens::{QuoteRefusal, QuoteTokenState};
    const TO: Address = [8; 20];
    let dir = Dir::new("quote-fee");
    let mut engine = dir.start();
    let body = spot_send(&TO, "USDC", "1");
    let later = encode(UserAction::SpotSend { destination: &format_hex_20(&TO), token: "USDC", amount: "1", time: NOW + 1 });
    // Each body and nonce signs for another user.
    let (user, other) = (signer(&signed(&body, NOW)), signer(&signed(&later, NOW + 1)));
    engine.credit_spot_user_balance(user, 0, 500_000_000).unwrap();
    engine.credit_spot_user_balance(other, 0, 500_000_000).unwrap();
    let total = |engine: &NodeEngine, user: &Address| engine.spot_user_balances(user).first().map(|(_, b)| b.total);

    let error = run(&mut engine, &body, NOW).unwrap_err().to_string();
    assert_eq!(error, "block refused: action 0: the fee for a new account is not implemented");
    let root = engine.abci_state_root();
    // Known and empty: no token can pay (`0x2bfc8b8`).
    engine.set_quote_tokens(Some(QuoteTokenState::default()));
    assert_ne!(engine.abci_state_root(), root);
    assert_eq!(run(&mut engine, &body, NOW).unwrap(), rejected(0x105));
    assert_eq!((total(&engine, &user), total(&engine, &TO)), (Some(500_000_000), None));

    // USDC cannot be enabled (no pair quoted in USDC lists it) or disabled (token 0).
    assert_eq!(engine.enable_quote_token(0, (&[], 0), &[], [1; 12], false), Ok(Err(QuoteRefusal::NotEligible)));
    assert_eq!(engine.disable_quote_token(0, &[]), Ok(Err(QuoteRefusal::NotEligible)));
    engine.set_quote_tokens(Some(QuoteTokenState { status: [(0, 0)].into(), ..Default::default() }));
    assert_eq!(run(&mut engine, &later, NOW + 1).unwrap(), APPLIED);
    // 1 USDC sent and 1 USDC paid for the new account.
    assert_eq!((total(&engine, &other), total(&engine, &TO)), (Some(300_000_000), Some(100_000_000)));

    // A token of wei decimals 8 with a USDC pair becomes a quote token; disabling it names its pairs.
    engine.register_spot_token(SpotTokenSpec { name: "AQ".into(), sz_decimals: 2, wei_decimals: 8 });
    assert_eq!(engine.enable_quote_token(1, (&[0], 0), &[0, 1], [2; 12], false), Ok(Ok(())));
    assert_eq!(engine.quote_tokens().unwrap().status, [(0, 0), (1, 0)].into());
    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let mut engine = dir.open();
    assert_eq!(engine.abci_state_root(), root);
    assert_eq!(engine.quote_tokens().unwrap().first_enabled, [(1, [2; 12])].into());
    assert_eq!(engine.disable_quote_token(1, &[0, 1]), Ok(Ok(vec![1])));
    assert_eq!(engine.enable_quote_token(1, (&[0], 0), &[0, 1], [3; 12], false), Ok(Err(QuoteRefusal::Text("quote token not allowed"))));
    assert_eq!(engine.enable_quote_token(1, (&[0], 0), &[0, 1], [3; 12], true), Ok(Ok(())));
    assert_eq!(engine.quote_tokens().unwrap().first_enabled, [(1, [2; 12])].into());
}

/// RE-011-i3918-l1-to-evm-queues: a `spotSend` to the system address of a token leaves a row, also
/// across a restart, and the next EVM block runs it.
#[test]
fn a_spot_send_to_the_evm_arrives_with_the_next_block() {
    use hl_node::l1_to_evm::{EvmContract, L1ToEvm};
    const NATIVE: Address = [0x22; 20];
    const USDC: Address = {
        let mut address = [0; 20];
        address[0] = 0x20;
        address
    };
    const CONTRACT: Address = [0xc0; 20];
    let dir = Dir::new("to-evm");
    let mut engine = dir.start();
    engine.register_spot_token(SpotTokenSpec { name: "HYPE".into(), sz_decimals: 2, wei_decimals: 8 });
    engine.set_spot_token_id(1, [0x11; 16]);
    let hype = format!("HYPE:0x{}", "11".repeat(16));
    let to_evm = |to: &Address, token: &str, amount: &str, time: u64| {
        encode(UserAction::SpotSend { destination: &format_hex_20(to), token, amount, time })
    };
    let bodies = [to_evm(&NATIVE, &hype, "1.5", NOW), to_evm(&USDC, "USDC", "2", NOW + 1)];
    let [first, second] = [0, 1].map(|i| signer(&signed(&bodies[i], NOW + i as u64)));
    for user in [first, second] {
        engine.credit_spot_user_balance(user, 0, 500_000_000).unwrap();
        engine.credit_spot_user_balance(user, 1, 500_000_000).unwrap();
    }
    let error = run(&mut engine, &bodies[0], NOW).unwrap_err().to_string();
    assert_eq!(error, "block refused: action 0: a transfer to the EVM is not implemented");

    let off = L1ToEvm {
        usdc_limit: 200_000_000,
        contracts: [(0, EvmContract { address: CONTRACT, extra_decimals: -2 })].into(),
        ..Default::default()
    };
    engine.set_l1_to_evm(Some(off.clone()));
    assert_eq!(run(&mut engine, &bodies[0], NOW).unwrap(), rejected(0x15f));
    engine.set_l1_to_evm(Some(L1ToEvm { enabled: true, ..off }));
    // The refused one has used its nonce, so its user sends again.
    let again = to_evm(&NATIVE, &hype, "1.5", NOW + 2);
    let user = signer(&signed(&again, NOW + 2));
    engine.credit_spot_user_balance(user, 1, 500_000_000).unwrap();
    assert_eq!(run(&mut engine, &again, NOW + 2).unwrap(), APPLIED);
    assert_eq!(run(&mut engine, &bodies[1], NOW + 1).unwrap(), APPLIED);
    let spot = |engine: &NodeEngine, user: &Address, token: usize| {
        engine.spot_user_balances(user).iter().find(|(t, _)| *t == token).map(|(_, b)| b.total)
    };
    assert_eq!([spot(&engine, &user, 1), spot(&engine, &NATIVE, 1)], [Some(350_000_000), Some(150_000_000)]);
    // 200,000 gas at 0.1 gwei is 0.00002 HYPE.
    assert_eq!([spot(&engine, &second, 0), spot(&engine, &second, 1)], [Some(300_000_000), Some(499_998_000)]);

    let (root, rows) = (engine.abci_state_root(), engine.l1_to_evm().cloned().unwrap());
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let mut engine = dir.open();
    assert_eq!((engine.abci_state_root(), engine.l1_to_evm()), (root, Some(&rows)));
    assert_eq!((rows.native.len(), rows.erc20.len(), rows.remaining.get(&second)), (1, 1, Some(&200_000_000)));

    engine.install_evm_system_contracts();
    // The genesis of the EVM gives the supply to the system address.
    let mut supply = engine.evm_state_mut().account(&NATIVE).cloned().unwrap_or_default();
    supply.balance = 10u128.pow(27);
    engine.evm_state_mut().set_account(NATIVE, supply);
    let build = |engine: &mut NodeEngine| {
        let (output, _) = engine
            .build_evm_block_from_pools(
                evm::system::EvmBlockKind::Small,
                NOW / 1_000,
                evm::ExecutorConfig::default(),
                &Default::default(),
                &mut evm::block_nonces::EvmPools::default(),
                None,
                &|_, _| false,
                &mut Vec::new(),
            )
            .unwrap();
        output.system.transactions
    };
    let ran = build(&mut engine);
    let to: Vec<_> = ran.iter().map(|row| (row.tx.caller, row.tx.kind, row.receipt.is_some())).collect();
    assert_eq!(to, [(NATIVE, evm::TxKind::Call(user), true), (USDC, evm::TxKind::Call(CONTRACT), true)]);
    assert_eq!(engine.evm_state_mut().account(&user).unwrap().balance, 1_500_000_000_000_000_000);
    let state = engine.l1_to_evm().unwrap();
    assert!(state.native.is_empty() && state.erc20.is_empty());
    let parent = state.last_small_block.unwrap();
    assert_eq!((parent.gas_used, parent.base_fee_wei), (0, evm::MIN_BASE_FEE_WEI));
    assert!(build(&mut engine).is_empty());
}

/// RE-011-i3918-evm-block-cadence: the end of an L1 block builds the EVM blocks that are due, and
/// they run what the block itself has queued.
#[test]
fn the_end_of_a_block_builds_the_due_evm_blocks() {
    use evm::u256::U256;
    use hl_node::l1_to_evm::{EvmContract, L1ToEvm};
    use node115_base::bucket_guard::BucketGuard;
    const NATIVE: Address = [0x22; 20];
    let bytes = |hex: &str| -> Vec<u8> {
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    };
    let dir = Dir::new("evm-cadence");
    let mut engine = dir.start();
    engine.register_spot_token(SpotTokenSpec { name: "HYPE".into(), sz_decimals: 2, wei_decimals: 8 });
    engine.set_spot_token_id(1, [0x11; 16]);
    engine.install_evm_system_contracts();
    let mut supply = engine.evm_state_mut().account(&NATIVE).cloned().unwrap_or_default();
    supply.balance = 10u128.pow(27);
    engine.evm_state_mut().set_account(NATIVE, supply);
    let guard = |bucket_millis, back| BucketGuard { bucket_millis, last_bucket: NOW / bucket_millis - back };
    let state = L1ToEvm { enabled: true, small_guard: guard(1_000, 1), big_guard: guard(60_000, 0), ..Default::default() };
    engine.set_l1_to_evm(Some(state.clone()));

    let hype = format!("HYPE:0x{}", "11".repeat(16));
    let bodies = [NOW, NOW + 1, NOW + 2].map(|time| {
        encode(UserAction::SpotSend { destination: &format_hex_20(&NATIVE), token: &hype, amount: "1.5", time })
    });
    let users: Vec<_> = (0..3).map(|i| signer(&signed(&bodies[i], NOW + i as u64))).collect();
    for &user in &users {
        engine.credit_spot_user_balance(user, 1, 500_000_000).unwrap();
    }
    let on_evm = |engine: &mut NodeEngine, user| engine.evm_state_mut().account(&user).map_or(0, |a| a.balance);
    let head = engine.evm_head();
    assert_eq!(run(&mut engine, &bodies[0], NOW).unwrap(), APPLIED);
    assert_eq!((engine.evm_head(), on_evm(&mut engine, users[0])), (head + 1, 15 * 10u128.pow(17)));
    let block = engine.evm_block_at(head + 1).unwrap();
    assert_eq!((block.timestamp, block.system_transactions.len()), (NOW / 1_000, 1));
    // The same second: the row waits.
    assert_eq!(run(&mut engine, &bodies[1], NOW + 1).unwrap(), APPLIED);
    assert_eq!((engine.evm_head(), on_evm(&mut engine, users[1])), (head + 1, 0));
    assert_eq!(engine.l1_to_evm().unwrap().native.len(), 1);

    // Both lanes are due. The small block comes first and takes both rows.
    let rows = engine.l1_to_evm().unwrap().native.clone();
    // RE-011-i3918-usdc-check: 100 units of the L1 for each that the wallet holds of the token, and the L1 owes 999,999,500.
    let wallet: Address = bytes("0b80659a4076e9e93c7dbe0f10675a16a3e5c206").try_into().unwrap();
    let token: Address = bytes("2b3370ee501b4a559b57d449569354196457d8ab").try_into().unwrap();
    // `token()`, and `balanceOf(address)` from the mapping in slot 9.
    let names_token = ["7f000000000000000000000000", "2b3370ee501b4a559b57d449569354196457d8ab", "5f5260205ff3"].concat();
    let mut key = [0; 64];
    key[12..32].copy_from_slice(&wallet);
    key[63] = 9;
    let mut balance = [0; 32];
    balance[24..].copy_from_slice(&10_000_000u64.to_be_bytes());
    let mut evm = engine.evm_state_mut();
    for (address, code) in [(wallet, bytes(&names_token)), (token, bytes("6004355f52600960205260405f20545f5260205ff3"))] {
        evm.set_contract(address, evm::keccak256(&code), code);
    }
    evm.sstore(token, evm::keccak256(&key), balance);
    evm.end_transaction();
    drop(evm);
    let contracts = [(0, EvmContract { address: wallet, extra_decimals: -2 })].into();
    engine.set_l1_to_evm(Some(L1ToEvm { big_guard: guard(60_000, 1), native: rows, contracts, usdc_limit: 999_999_500, ..state }));
    assert_eq!(run(&mut engine, &bodies[2], NOW + 2).unwrap(), APPLIED);
    assert_eq!(engine.evm_head(), head + 3);
    let count = |n| engine.evm_block_at(head + n).unwrap().system_transactions.len();
    assert_eq!([count(2), count(3)], [2, 0]);
    let after = engine.l1_to_evm().cloned().unwrap();
    assert_eq!((after.usdc_stopped, after.highest_rest), (false, U256::from_u64(500)));

    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let mut engine = dir.open();
    assert_eq!((engine.abci_state_root(), engine.l1_to_evm()), (root, Some(&after)));
    // One unit short: this stops USDC and leaves the highest rest.
    engine.set_l1_to_evm(Some(L1ToEvm { small_guard: guard(1_000, 1), usdc_limit: 1_000_000_001, ..after }));
    let body = encode(UserAction::SpotSend { destination: &format_hex_20(&NATIVE), token: &hype, amount: "1", time: NOW + 3 });
    engine.credit_spot_user_balance(signer(&signed(&body, NOW + 3)), 1, 500_000_000).unwrap();
    assert_eq!(run(&mut engine, &body, NOW + 3).unwrap(), APPLIED);
    let after = engine.l1_to_evm().unwrap();
    assert_eq!((engine.evm_head(), after.usdc_stopped, after.highest_rest), (head + 4, true, U256::from_u64(500)));

    // HyperEvm.ul also stops withdrawals. Keep it in the bridge section
    // while the optional transfer snapshot is absent, including on disk.
    engine.set_l1_to_evm(None);
    let root = engine.abci_state_root();
    engine.persist_checkpoint().unwrap();
    drop(engine);
    let mut engine = dir.open();
    assert_eq!(engine.abci_state_root(), root);
    assert!(engine.l1_to_evm().is_none());
    engine.set_l1_to_evm(Some(L1ToEvm::default()));
    assert!(engine.l1_to_evm().unwrap().usdc_stopped);
}

/// RE-011-i3918-node-state-reads: the contract of a token reads the height of the block whose end calls it, and
/// the balance that the transfer in this block has left.
#[test]
fn a_contract_reads_the_l1_as_the_transfer_to_it_has_left_it() {
    use hl_node::l1_to_evm::{EvmContract, L1ToEvm};
    use node115_base::bucket_guard::BucketGuard;
    const CONTRACT: Address = [0xc0; 20];
    let dir = Dir::new("evm-reads");
    let mut engine = dir.start();
    for (name, id) in [("HYPE", [0x11; 16]), ("ABC", [0x22; 16])] {
        engine.register_spot_token(SpotTokenSpec { name: name.into(), sz_decimals: 2, wei_decimals: 8 });
        engine.set_spot_token_id(if name == "HYPE" { 1 } else { 2 }, id);
    }
    engine.install_evm_system_contracts();
    // transfer(user, wei): slot 0 is the word of 0x0809, slot 1 the first of 0x0801(user, 2).
    let code = [
        &[0x60, 0x04, 0x35, 0x5f, 0x52, 0x60, 0x02, 0x60, 0x20, 0x52][..],
        &[0x60, 0x20, 0x60, 0x80, 0x5f, 0x5f, 0x61, 0x08, 0x09, 0x5a, 0xfa, 0x50],
        &[0x60, 0x60, 0x60, 0xa0, 0x60, 0x40, 0x5f, 0x61, 0x08, 0x01, 0x5a, 0xfa, 0x50],
        &[0x60, 0x80, 0x51, 0x5f, 0x55, 0x60, 0xa0, 0x51, 0x60, 0x01, 0x55, 0x00],
    ]
    .concat();
    engine.evm_state_mut().set_contract(CONTRACT, evm::keccak256(&code), code);
    let mut system = [0; 20];
    (system[0], system[19]) = (0x20, 2);
    let body = encode(UserAction::SpotSend {
        destination: &format_hex_20(&system),
        token: &format!("ABC:0x{}", "22".repeat(16)),
        amount: "1.5",
        time: NOW,
    });
    let user = signer(&signed(&body, NOW));
    for token in [1, 2] {
        engine.credit_spot_user_balance(user, token, 500_000_000).unwrap();
    }
    engine.set_l1_to_evm(Some(L1ToEvm {
        enabled: true,
        contracts: [(2, EvmContract { address: CONTRACT, extra_decimals: 0 })].into(),
        small_guard: BucketGuard { bucket_millis: 1_000, last_bucket: NOW / 1_000 - 1 },
        ..Default::default()
    }));
    let before = engine.latest_height();
    assert_eq!(run(&mut engine, &body, NOW).unwrap(), APPLIED);
    let slots = |engine: &NodeEngine| {
        [0, 1].map(|slot: u8| {
            let mut key = [0; 32];
            key[31] = slot;
            u64::from_be_bytes(engine.evm_state().storage_peek(&CONTRACT, &key)[24..].try_into().unwrap())
        })
    };
    assert_eq!(slots(&engine), [before + 1, 350_000_000]);
    assert_eq!(engine.latest_height(), before + 1);
    engine.persist_checkpoint().unwrap();
    drop(engine);
    assert_eq!(slots(&dir.open()), [before + 1, 350_000_000]);
}

/// `webData2` and `webData3` report what each user moved in and out, also after a restart:
/// RE-015-i3921-cum-ledger-writers-115 and RE-015-i3921-web-data-state-115.
#[test]
fn web_data_reports_the_moves_of_a_user() {
    use std::sync::{Arc, RwLock};

    use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};

    const TO: Address = [0x42; 20];
    let dir = Dir::new("web-data-3");
    let mut engine = dir.start();
    {
        // `meta` needs a built-in margin table.
        let mut perps = engine.perps_mut();
        perps.margin_tables.clear();
        perps.markets[0].margin_table = 5;
    }
    let body = send(&TO, "12.345678", NOW);
    let user = signer(&signed(&body, NOW));
    engine.perps_mut().balances.extend([(user, 20_000_000), (TO, 0)]);
    assert_eq!(run(&mut engine, &body, NOW).unwrap(), APPLIED);
    assert_eq!([user, TO, [9; 20]].map(|user| engine.cum_ledger_cents(&user)), [Some(-1_234), Some(1_234), Some(0)]);
    engine.persist_checkpoint().unwrap();
    drop(engine);

    let server = LocalHttpServer::start(
        Arc::new(RwLock::new(dir.open())),
        HttpServerConfig { bind_addr: ([127, 0, 0, 1], 0).into(), serve_info: true, serve_evm_rpc: false },
    )
    .unwrap();
    let ask = |body: String| {
        let reply = http_post(server.local_addr(), "/info", &body).unwrap();
        assert_eq!(reply.status_code, 200, "{body}: {}", reply.body);
        reply.body
    };
    for (user, cum_ledger, cash) in [(user, "-12.34", "7.654322"), (TO, "12.34", "12.345678"), ([9; 20], "0.0", "0.0")] {
        let user = format_hex_20(&user);
        let expected = format!(
            r#"{{"userState":{{"agentAddress":null,"agentValidUntil":null,"cumLedger":"{cum_ledger}","serverTime":{NOW},"isVault":false,"user":"{user}"}},"perpDexStates":[{{"totalVaultEquity":"0.0"}}]}}"#
        );
        assert_eq!(ask(format!(r#"{{"type":"webData3","user":"{user}"}}"#)), expected);

        // The two nested values are the replies to their own requests.
        let state = ask(format!(r#"{{"type":"clearinghouseState","user":"{user}"}}"#));
        assert!(state.contains(&format!(r#""withdrawable":"{cash}","assetPositions":[]"#)), "{state}");
        let meta = ask(r#"{"type":"meta"}"#.into());
        let expected = format!(
            r#"{{"clearinghouseState":{state},"leadingVaults":[],"totalVaultEquity":"0.0","openOrders":[],"agentAddress":null,"agentValidUntil":null,"cumLedger":"{cum_ledger}","meta":{meta},"assetCtxs":[],"serverTime":{NOW},"isVault":false,"user":"{user}","twapStates":[]}}"#
        );
        assert_eq!(ask(format!(r#"{{"type":"webData2","user":"{user}"}}"#)), expected);
    }
    server.stop();
}
