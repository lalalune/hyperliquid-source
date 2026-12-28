//! The fees of a `usdSend` to a new account and of a `withdraw3`, which
//! `0x4482950` and `0x4479590` share in #115.

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, RwLock};

use action_wire::Address;
use action_wire::eip712::ChainSelector;
use action_wire::user::{ContainerMode, DataMode, SignedAction, UserAction, UserSignedAction};
use clearinghouse::spot_clearinghouse::SpotTokenSpec;
use global_constants::ChainName;
use hl_node::block_actions::{ActionResult, encode_payload};
use hl_node::engine::{NodeBlock, NodeEngine, format_hex_20};
use hl_node::http_server::{HttpServerConfig, LocalHttpServer, http_post};
use hl_node::l1_validators::{Profile, ValidatorStore};
use hl_node::perp_ledger::PerpMarket;
use hl_node::trades::{TradeTerms, Trading};
use node115_base::bucket_guard::BucketGuard;
use node115_consensus::verification_primitives;
use node115_staking::snapshot_publication::{Member, Moment};

const NOW: u64 = 1_735_689_600_000;
const NEW: Address = [0x42; 20];
const OTHER: Address = [0x43; 20];
const SHARE: Address = [0x51; 20];
const REST: Address = [0x52; 20];
const A: Address = [0x61; 20];
const B: Address = [0x62; 20];

fn signed(action: &[u8]) -> SignedAction<'_> {
    let mut signature = [1; 65];
    signature[64] = 27;
    SignedAction { signature, vault_address: None, action, is_frontend: false, nonce: NOW, expires_after: None }
}

fn send(to: &Address, amount: &str) -> Vec<u8> {
    encode(UserAction::UsdSend { destination: &format_hex_20(to), amount, time: NOW })
}

fn withdraw(to: &Address, amount: &str) -> Vec<u8> {
    encode(UserAction::Withdraw { destination: &format_hex_20(to), amount, time: NOW })
}

fn encode(action: UserAction<'_>) -> Vec<u8> {
    let mut signature_chain_id_le = [0; 32];
    signature_chain_id_le[..3].copy_from_slice(&[0xee, 0x6e, 0x06]);
    UserSignedAction { signature_chain_id_le, chain: ChainSelector::Testnet, action }
        .encode(ContainerMode::Map, DataMode::Binary)
        .unwrap()
}

struct Dir(std::path::PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Net {
    engine: NodeEngine,
    dir: Dir,
}

impl Net {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("hl-activation-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &dir).unwrap();
        engine.register_spot_token(SpotTokenSpec { name: "USDC".into(), sz_decimals: 8, wei_decimals: 8 });
        let mut perps = engine.perps_mut();
        perps.markets.push(PerpMarket {
            name: "ABC".into(),
            sz_decimals: 2,
            margin_table: 50,
            oracle_px: 10_000,
            mark_px: 10_000,
        });
        let terms = TradeTerms {
            fee_rates: [0.0; 2],
            quote_price: 0.5,
            fee_shares: vec![(SHARE, 0.25)],
            fee_remainder: REST,
            max_withdraw_leverage: 10,
        };
        perps.trading = Some(Trading::new(terms, BucketGuard::new(1_000), BucketGuard::new(3_600_000)));
        drop(perps);
        engine.begin_block_guard_mut().bucket_millis = 1_000;
        Self { engine, dir: Dir(dir) }
    }

    /// Stakes of the signers, one key each.
    fn stake(&mut self, signers: &[(Address, u64)]) {
        let member = |(index, &(signer, stake))| {
            let other = Profile { cold: [0xcc; 20], stakes: [([0xdd; 20], stake)].into() };
            ([index as u8 + 1; 32], Member { signer, other })
        };
        self.engine.l1_validators_mut().store = Some(ValidatorStore {
            history: Default::default(),
            active: signers.iter().enumerate().map(member).collect(),
            moment: Moment { packed_date: 0, seconds: 0, nanos: 0 },
            period: NonZeroU64::new(86_400).unwrap(),
            selected_epoch: 0,
            next_epoch: 1,
        });
    }

    /// Fund the signer of `action` with 3 USD, and run it in a block.
    fn run(&mut self, action: &[u8], unpaid: bool) -> (Address, Result<ActionResult, String>) {
        let curve = &verification_primitives().curve;
        let user = signed(action).recover_named_signer(ChainSelector::Testnet, curve).unwrap();
        self.engine.perps_mut().balances.insert(user, 3_000_000);
        if unpaid {
            self.engine.l1_validators_mut().unpaid.insert(user);
        }
        let height = self.engine.latest_height() + 1;
        let tx_payload = encode_payload(NOW, &[signed(action)]).unwrap();
        let block = NodeBlock { height, round: height, proposer_id: 0, tx_payload, evm_kvs_writes: vec![] };
        let result = self.engine.apply_block(block).map_err(|error| error.to_string());
        (user, result.map(|_| self.engine.last_action_results()[0].clone()))
    }

    /// Balances without those of `user`.
    fn others(&mut self, user: Address) -> BTreeMap<Address, i64> {
        let mut rows = self.engine.perps_mut().balances.clone();
        rows.remove(&user);
        rows
    }

    fn fee_value(&mut self) -> i64 {
        self.engine.perps_mut().trading.as_ref().unwrap().fee_value()
    }
}

#[test]
fn without_validators_the_fee_goes_to_the_routes() {
    let mut net = Net::new("routes");
    let (user, result) = net.run(&send(&NEW, "2.5"), false);
    assert_eq!(result, Ok(ActionResult::Applied));
    assert_eq!(net.engine.perps_mut().balances[&user], 500_000);
    assert_eq!(net.others(user), [(NEW, 1_500_000), (SHARE, 250_000), (REST, 750_000)].into());
    // The tracker counts the fee at the price of the collateral.
    assert_eq!(net.fee_value(), 500_000);
}

#[test]
fn validators_share_the_fee_by_stake_first() {
    let mut net = Net::new("stake");
    net.stake(&[(A, 1), (B, 2), (OTHER, 0)]);
    let (user, result) = net.run(&send(&NEW, "2.5"), false);
    assert_eq!(result, Ok(ActionResult::Applied));
    // What truncation leaves goes on, and a share of 0 still makes a row.
    let want = [(NEW, 1_500_000), (A, 333_333), (B, 666_666), (SHARE, 0), (REST, 1)];
    assert_eq!(net.others(user), want.into());
    assert_eq!(net.fee_value(), 0);
}

#[test]
fn a_fee_without_a_rest_skips_the_routes() {
    let mut net = Net::new("exact");
    net.stake(&[(A, 1), (B, 1)]);
    let (user, result) = net.run(&send(&NEW, "2.5"), false);
    assert_eq!(result, Ok(ActionResult::Applied));
    assert_eq!(net.others(user), [(NEW, 1_500_000), (A, 500_000), (B, 500_000)].into());
}

#[test]
fn the_fee_clears_the_mark_of_a_deposit() {
    let mut net = Net::new("mark");
    net.engine.perps_mut().balances.insert(OTHER, 7);
    let body = send(&OTHER, "2.5");
    let (user, result) = net.run(&body, true);
    assert_eq!(result, Ok(ActionResult::Applied));
    assert_eq!(net.others(user)[&OTHER], 1_500_007);
    assert!(net.engine.l1_validators().unpaid.is_empty());

    // A refused send keeps it.
    let mut net = Net::new("kept");
    let (user, result) = net.run(&send(&OTHER, "1"), true);
    assert_eq!(result, Ok(ActionResult::Rejected(0x5e)));
    assert!(net.engine.l1_validators().unpaid.contains(&user));
    assert_eq!(net.others(user), BTreeMap::new());

    // So does one without a fee.
    let mut free = [0; 20];
    free[0] = 0x30;
    let (user, result) = net.run(&send(&free, "1"), true);
    assert_eq!(result, Ok(ActionResult::Applied));
    assert!(net.engine.l1_validators().unpaid.contains(&user));
}

#[test]
fn a_withdrawal_goes_to_the_bridge_without_its_fee() {
    let mut net = Net::new("withdraw");
    net.stake(&[(A, 1), (B, 2)]);
    *net.engine.withdraw_fee_mut() = Some(1_000_000);
    net.engine.bridge2_state_mut().bal = 10_000_000;
    let (user, result) = net.run(&withdraw(&NEW, "2.5"), true);
    assert_eq!(result, Ok(ActionResult::Applied));
    assert_eq!(net.engine.perps_mut().balances[&user], 500_000);
    // The destination is an address of the other chain, and gets nothing here.
    assert_eq!(net.others(user), [(A, 333_333), (B, 666_666), (SHARE, 0), (REST, 1)].into());
    assert!(net.engine.l1_validators().unpaid.is_empty());
    let bridge = net.engine.bridge2_state();
    assert_eq!(bridge.bal, 8_500_000);
    let rows: Vec<_> = bridge.pending_withdrawals.values().collect();
    assert_eq!(rows.len(), 1);
    let row = (rows[0].user, rows[0].destination, rows[0].usd, rows[0].nonce);
    assert_eq!(row, (user, NEW, 1_500_000, NOW * 1_000));

    let root = net.engine.abci_state_root();
    net.engine.persist_checkpoint().unwrap();
    drop(net.engine);
    let mut engine = NodeEngine::open_or_restore(ChainName::Testnet, &net.dir.0).unwrap();
    assert_eq!(engine.abci_state_root(), root);
    assert_eq!(*engine.withdraw_fee_mut(), Some(1_000_000));
    assert_eq!(engine.bridge2_state().pending_withdrawals.len(), 1);
}

#[test]
fn refused_withdrawals_change_nothing() {
    let mut net = Net::new("refused");
    let (_, result) = net.run(&withdraw(&NEW, "2.5"), false);
    assert_eq!(result, Err("block refused: action 0: withdraw3 is not implemented".into()));
    *net.engine.withdraw_fee_mut() = Some(1_000_000);
    net.engine.bridge2_state_mut().bal = 3_500_000;
    for (to, amount, tag) in [
        (NEW, "0", 0x31),
        (NEW, "3.500001", 0x28),
        (NEW, "3.5", 0x34),
        (NEW, "1", 0x5f),
        ([0; 20], "2", 0x3a),
    ] {
        let (user, result) = net.run(&withdraw(&to, amount), true);
        assert_eq!(result, Ok(ActionResult::Rejected(tag)), "{amount}");
        assert_eq!(net.engine.perps_mut().balances[&user], 3_000_000);
        assert!(net.engine.l1_validators().unpaid.contains(&user));
    }
    let bridge = net.engine.bridge2_state();
    assert_eq!((bridge.bal, bridge.pending_withdrawals.len()), (3_500_000, 0));
    assert_eq!(net.fee_value(), 0);
}

/// `RE-012-i11361-user-table-role`: a row of the table of users makes a `user`. A send leaves one for both.
#[test]
fn a_send_makes_users_of_both_accounts() {
    let mut net = Net::new("roles");
    net.stake(&[(A, 1), (B, 2)]);
    // Less than a cent arrives, which leaves a row too.
    let (user, result) = net.run(&send(&NEW, "1.000001"), false);
    assert_eq!(result, Ok(ActionResult::Applied));
    assert_eq!(net.others(user)[&NEW], 1);
    let ask = |engine: NodeEngine| {
        let engine = Arc::new(RwLock::new(engine));
        let bind_addr = ([127, 0, 0, 1], 0).into();
        let config = HttpServerConfig { bind_addr, serve_info: true, serve_evm_rpc: false };
        let server = LocalHttpServer::start(Arc::clone(&engine), config).unwrap();
        let roles = [user, NEW, OTHER, A, [0xcc; 20], [0xdd; 20], [0x22; 20]].map(|user| {
            let body = format!(r#"{{"type":"userRole","user":"{}"}}"#, format_hex_20(&user));
            let reply = http_post(server.local_addr(), "/info", &body).unwrap();
            (reply.status_code, if reply.status_code == 200 { reply.body } else { String::new() })
        });
        server.stop();
        roles
    };
    let role = |name| (200, format!(r#"{{"role":"{name}"}}"#));
    // A validator, its owner, its delegator and the native system address may have a row that is not known here.
    let open = || (500, String::new());
    let want = [role("user"), role("user"), role("missing"), open(), open(), open(), open()];
    let Net { engine, dir } = net;
    engine.persist_checkpoint().unwrap();
    assert_eq!(ask(engine), want);
    assert_eq!(ask(NodeEngine::open_or_restore(ChainName::Testnet, &dir.0).unwrap()), want);
}


/// 0x55f5df9 calls 0x4479590 directly. The request belongs to the
/// destination, while the signer pays the full cost.
#[test]
fn reserve_weight_uses_fee_routes_and_persists_the_request_budget() {
    use action_wire::user::L1Action;
    use node115_abci::state::named_checkpoint_typed::decode_named_checkpoint;

    let mut net = Net::new("reserve-weight");
    net.stake(&[(A, 1), (B, 2)]);
    let state = decode_named_checkpoint(include_bytes!(
        "../../../research/work-items/RE-012-i11358-state-file-clocks/clocks.rmp"
    )).unwrap();
    net.engine.load_locus_ust(&state.locus.ust);
    let owner = [0x91; 20];
    assert_eq!(net.engine.charged_weight(&owner), 10);
    let body = L1Action::ReserveRequestWeight { weight: 25, destination: Some(owner) }
        .encode(ContainerMode::Map).unwrap();
    let (payer, result) = net.run(&body, false);
    assert_eq!(result, Ok(ActionResult::Applied));
    assert_eq!(net.engine.perps().balances[&payer], 2_987_500);
    assert_eq!(net.others(payer), [(SHARE, 3_125), (REST, 9_375)].into());
    assert_eq!(net.fee_value(), 6_250);
    let root = net.engine.abci_state_root();
    net.engine.persist_checkpoint().unwrap();
    drop(net.engine);

    let engine = NodeEngine::open_or_restore(ChainName::Testnet, &net.dir.0).unwrap();
    assert_eq!(engine.abci_state_root(), root);
    let config = HttpServerConfig {
        bind_addr: ([127, 0, 0, 1], 0).into(),
        serve_info: true,
        serve_evm_rpc: false,
    };
    let server = LocalHttpServer::start(Arc::new(RwLock::new(engine)), config).unwrap();
    for (user, used, surplus) in [(payer, 1, 0), (owner, 0, 15), ([0xf0; 20], 0, 4_294_967_168u64)] {
        let body = format!(r#"{{"type":"userRateLimit","user":"{}"}}"#, format_hex_20(&user));
        let response = http_post(server.local_addr(), "/info", &body).unwrap();
        assert_eq!(response.status_code, 200);
        assert_eq!(response.body, format!(
            r#"{{"cumVlm":"0.0","nRequestsUsed":{used},"nRequestsCap":10000,"nRequestsSurplus":{surplus}}}"#
        ));
    }
    server.stop();
}
