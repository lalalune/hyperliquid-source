//! Exercise the deploy selectors through the signed local block and disk checkpoint.
use super::{EngineError, NodeBlock, NodeEngine};
use crate::block_actions::{ActionResult, encode_payload};
use crate::l1_validators::L1Validators;
use crate::ledgers::Ledgers;
use crate::perp_deploy::{Auction, DeployInputs, Deployment};
use crate::spot_deployment;
use ActionResult::{Applied, Rejected};
use action_wire::user::{
    ContainerMode, SignedAction,
    nested::{NestedAction, perp::*},
};
use action_wire::{Address, eip712::ChainSelector};
use dex_registry::disabled_state_codec::DisabledState;
use dex_registry::registry::{Pdi, RegistrationContext};
use dex_registry::schema::{DexMetadata, Hip3Limits, WireMode};
use global_constants::ChainName;
use node115_consensus::verification_primitives;
use std::path::PathBuf;

#[cfg(test)]
mod info;
pub(crate) mod l1_votes;
mod migration;
mod oracle;

const START: u64 = 1_735_689_600_000;
const CHAIN: ChainName = ChainName::Testnet;
const OWNER: Address = [0x5d; 20];
const OTHER: Address = [0x0e; 20];
const UNIT: u64 = 10_000_000_000;

pub(super) fn inputs() -> DeployInputs {
    DeployInputs {
        limits: Hip3Limits {
            total_oi_cap2: 11,
            oi_sz_cap_per_perp: 12,
            max_transfer_ntl2: 13,
            max_under_initial_margin_transfer_ntl2: 14,
            daily_px_range: 15.try_into().unwrap(),
            max_n_users_with_positions: 16,
        },
        auction: Some(Auction {
            context: RegistrationContext {
                tag: 1,
                price: 300,
                token: 0,
            },
            bucket_millis: 1_000,
            bucket_id: START / 1_000,
            start_price: 1_000,
            floor: 100,
        }),
        require_isolated: false,
        class_4_open: false,
        other_classes_open: false,
        classes: Default::default(),
        deployment_classes: [(OWNER, None), (OTHER, None)].into(),
        aqav2_roles: Default::default(),
        active_outcome_deployers: Default::default(),
        names_68: Default::default(),
        names_38: Default::default(),
    }
}

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("hl-node-dex-{name}-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn engine(&self) -> NodeEngine {
        let mut node = NodeEngine::open_or_restore(CHAIN, &self.0).unwrap();
        let (spot, market, quotes, books) = spot_deployment::sample(OWNER);
        node.ledgers.spot = spot;
        node.ledgers.books = books;
        node.ledgers.l1_validators = L1Validators::sample();
        for user in [OWNER, OTHER] {
            node.ledgers.withdrawals.user_balances.insert(user, UNIT);
            node.ledgers.spot.user_states.entry(user).or_default();
        }
        node.set_quote_tokens(Some(quotes));
        node.set_deployment(Some(Deployment::new(inputs(), Some(market))));
        node
    }

    fn reopen(&self, node: NodeEngine) -> NodeEngine {
        let root = node.abci_state_root();
        let height = node.latest_height();
        let before = node.ledgers.encode();
        node.persist_checkpoint().unwrap();
        drop(node);
        let node = NodeEngine::open_or_restore(CHAIN, &self.0).unwrap();
        assert_eq!(node.restored_from_checkpoint(), Some(height));
        assert_eq!(node.abci_state_root(), root);
        assert_eq!(node.compute_state_root().unwrap(), root);
        assert_eq!(node.ledgers.encode(), before);
        node
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn wire(operation: PerpDeploy<'_>) -> Vec<u8> {
    NestedAction::PerpDeploy(operation)
        .encode(ContainerMode::Map)
        .unwrap()
}

fn register(dex: &str, coin: &str, new: bool) -> Vec<u8> {
    wire(PerpDeploy::RegisterAsset(RegisterAsset {
        max_gas: None,
        asset_request: AssetRequest {
            coin,
            sz_decimals: 2,
            oracle_px: "10.5",
            margin_table_id: 1,
            only_isolated: true,
        },
        dex,
        schema: new.then_some(DexSchema {
            full_name: "Test market",
            collateral_token: 0,
            oracle_updater: Some([8; 20]),
            is_star: false,
        }),
    }))
}

fn append(coin: &str, price: &str, max_gas: Option<u64>) -> Vec<u8> {
    wire(PerpDeploy::RegisterAsset2(RegisterAsset2 {
        max_gas,
        asset_request: AssetRequest2 {
            coin,
            sz_decimals: 2,
            oracle_px: price,
            margin_table_id: 50,
            margin_mode: MarginMode::NoCross,
        },
        dex: "xyz",
        schema: None,
    }))
}

fn halt(coin: &str, is_halted: bool) -> Vec<u8> {
    wire(PerpDeploy::HaltTrading(HaltTrading { coin, is_halted }))
}

fn disable(name: &str) -> Vec<u8> {
    wire(PerpDeploy::DisableDex(name))
}

fn quote(arm: u8) -> Vec<u8> {
    let data =
        include_str!("../../../../research/work-items/RE-005-node115-spot-deploy/actions.tsv");
    let row = data
        .lines()
        .find(|s| s.starts_with(&format!("{arm}\t1\t")))
        .unwrap();
    let hex = row.split('\t').nth(3).unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn signed(ms: u64, bytes: &[u8]) -> (SignedAction<'_>, Address) {
    let mut signature = [1; 65];
    signature[64] = 27;
    let action = SignedAction {
        signature,
        vault_address: None,
        action: bytes,
        is_frontend: false,
        nonce: ms,
        expires_after: None,
    };
    let key = action
        .recover_named_signer(ChainSelector::Testnet, &verification_primitives().curve)
        .unwrap();
    (action, key)
}

// Like the other signed-action tests, use a fixed synthetic signature. Map
// the recovered test address through the agent tracker before each block.
// The payload, signing hash, admission, nonce, weight and handler all run.
fn block(node: &mut NodeEngine, user: Address, ms: u64, bytes: &[u8]) -> NodeBlock {
    let (action, key) = signed(ms, bytes);
    // A fresh tracker avoids exercising the unrelated pending-removal queue.
    node.ledgers.agents = crate::agents::Agents::new();
    node.ledgers
        .agents
        .approve(CHAIN, ms, user, 0, (key, false), None)
        .unwrap()
        .unwrap();
    node.refresh_state_root();
    NodeBlock {
        height: node.latest_height() + 1,
        round: node.latest_round() + 1,
        proposer_id: 1,
        tx_payload: encode_payload(ms, &[action]).unwrap(),
        evm_kvs_writes: vec![],
    }
}

fn apply(node: &mut NodeEngine, user: Address, ms: u64, bytes: Vec<u8>, expected: ActionResult) {
    let block = block(node, user, ms, &bytes);
    let before = node.ledgers.replay.charged(&user);
    let root = node.apply_block(block).unwrap();
    assert_eq!(
        node.last_action_results(),
        &[expected],
        "deployment at ms {ms}"
    );
    assert_eq!(node.ledgers.replay.charged(&user), before + 1);
    assert_eq!(root, node.compute_state_root().unwrap());
}

fn rows(node: &NodeEngine) -> Vec<u8> {
    Deployment::encode(node.deployment())
}

fn metadata(node: &NodeEngine, name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    node.deployment()
        .unwrap()
        .dex(name)
        .unwrap()
        .metadata
        .encode_msgpack(WireMode::Map, &mut bytes);
    bytes
}

#[test]
fn signed_create_append_halt_disable_and_disk_reload() {
    let home = Home::new("lifecycle");
    let mut node = home.engine();
    apply(
        &mut node,
        OWNER,
        START,
        register("xyz", "xyz:NEW", true),
        Applied,
    );
    apply(
        &mut node,
        OTHER,
        START + 1,
        register("abc", "abc:BTC", true),
        Applied,
    );
    let abc = metadata(&node, "abc");
    apply(
        &mut node,
        OWNER,
        START + 2,
        append("xyz:TWO", "12.125", None),
        Applied,
    );
    let row = node.deployment().unwrap().dex("xyz").unwrap();
    assert_eq!(row.pdi, Pdi(1));
    let records = &row.clearinghouse.house.metadata.assets.records;
    assert_eq!((records[0].flag, records[1].flag), (2, 1));
    assert_eq!(
        row.asset_entries
            .iter()
            .map(|e| (e.word_110, e.word_108, e.word_118))
            .collect::<Vec<_>>(),
        [(10_000, 105_000, 0), (10_001, 121_250, 0)]
    );
    let oracles = &row.clearinghouse.house.oracle;
    assert_eq!(oracles[1][0].values, [121_250; 2]);
    assert_eq!(oracles[1][0], oracles[1][1]);
    assert_eq!(
        oracles[1][2].stamp,
        [0x1a, 0x40, 0xf6, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(oracles[1][0].stamp[8..], 2_000_000u32.to_le_bytes());
    let mut node = home.reopen(node);
    for coin in ["xyz:NEW", "xyz:TWO"] {
        let ms = START + 3 + u64::from(coin == "xyz:TWO");
        apply(&mut node, OWNER, ms, halt(coin, false), Applied);
    }
    apply(&mut node, OWNER, START + 5, disable("xyz"), Rejected(0xf0));
    apply(&mut node, OWNER, START + 6, halt("xyz:NEW", true), Applied);
    apply(&mut node, OWNER, START + 7, disable("xyz"), Rejected(0xf0));
    apply(
        &mut node,
        OWNER,
        START + 300_005,
        halt("xyz:TWO", true),
        Rejected(0x7d),
    );
    apply(
        &mut node,
        OWNER,
        START + 300_006,
        halt("xyz:TWO", true),
        Applied,
    );
    apply(&mut node, OWNER, START + 300_007, disable("xyz"), Applied);
    let mut node = home.reopen(node);
    let deployment = node.deployment().unwrap();
    let xyz = deployment.dex("xyz").unwrap();
    let DexMetadata::Hip3 {
        schema,
        state,
        limits,
        ..
    } = &xyz.metadata
    else {
        unreachable!()
    };
    assert_eq!(schema.deployer, OWNER);
    assert_eq!(schema.oracle_updater, Some([8; 20]));
    assert_eq!(*limits, inputs().limits);
    assert_eq!(state.disabled_state, DisabledState::UserDisabled);
    assert_eq!(*xyz.clearinghouse.halted(), [10_000, 10_001].into());
    assert_eq!(deployment.dex("abc").unwrap().pdi, Pdi(2));
    assert_eq!(metadata(&node, "abc"), abc);
    let before = rows(&node);
    for (offset, op) in [
        disable("xyz"),
        append("xyz:BAD", "1", None),
        halt("xyz:NEW", false),
    ]
    .into_iter()
    .enumerate()
    {
        apply(
            &mut node,
            OTHER,
            START + 300_008 + offset as u64,
            op,
            Rejected(0x178),
        );
        assert_eq!(rows(&node), before);
    }
}

/// The fourth asset of a DEX and each later one costs the price of the
/// auction, once per bucket.
fn open_auction(node: &mut NodeEngine) {
    let deployment = node.ledgers.deployment.as_mut().unwrap();
    deployment.inputs.auction.as_mut().unwrap().context.tag = 0;
    let spot = node.ledgers.spot.user_states.get_mut(&OWNER).unwrap();
    spot.entry(0).or_default().total = 10_000;
}

/// Runs of haltTrading, disableDex and the asset step on a DEX that #115 made
/// (`RE-007-i3920-new-asset-halted`), against the same signed actions.
#[test]
fn a_new_asset_is_halted_until_the_deployer_resumes_it() {
    const ORACLE: &str = include_str!(
        "../../../../research/work-items/RE-007-i3920-new-asset-halted/oracle.tsv"
    );
    let mut steps_run = 0;
    for line in ORACLE.lines().filter(|line| !line.starts_with('#')) {
        let [label, steps, results] = line.split('\t').collect::<Vec<_>>()[..] else {
            panic!("{line}")
        };
        let home = Home::new(&format!("new-asset-{label}"));
        let mut node = home.engine();
        apply(&mut node, OWNER, START, register("xyz", "xyz:TEST", true), Applied);
        for (i, coin) in ["xyz:B", "xyz:C", "xyz:D"].into_iter().enumerate() {
            open_auction(&mut node);
            apply(&mut node, OWNER, START + 1 + i as u64, append(coin, "8", None), Applied);
        }
        let mut halts = Vec::new();
        let mut results = results.split(" ;; ");
        let check = |node: &NodeEngine, state: &str, halts: &[(u64, u64)], step: &str| {
            let [halted, settled, disabled] = state.split(" | ").collect::<Vec<_>>()[..] else {
                panic!("{state}")
            };
            let row = node.deployment().unwrap().dex("xyz").unwrap();
            let DexMetadata::Hip3 { state, .. } = &row.metadata else { unreachable!() };
            let got: Vec<_> = row.clearinghouse.halted().iter().map(|id| id % 10_000).collect();
            let want: Vec<u64> =
                halted.split(' ').filter(|id| *id != "-").map(|id| id.parse().unwrap()).collect();
            assert_eq!(got, want, "{label}: {step}");
            let second = settled.strip_prefix("2026/100/").map(|time| {
                time.strip_suffix(".000000000").unwrap().parse::<u64>().unwrap() - 3_600
            });
            let at = second.map_or(0, |second| {
                halts.iter().rfind(|(halt, _)| *halt == second).expect("a halt").1
            });
            let at = crate::perp_ledger::exchange_time(at).unwrap();
            assert_eq!(exchange::clock::ExchangeTime::from(state.last_settlement_time), at, "{label}: {step}");
            assert_eq!(state.disabled_state as u8, disabled.parse::<u8>().unwrap(), "{label}: {step}");
        };
        check(&node, results.next().unwrap(), &halts, "new");
        for (i, (step, result)) in steps.split(", ").zip(results).enumerate() {
            let mut words = step.split(' ');
            let second: u64 = words.next().unwrap().parse().unwrap();
            let ms = START + 10 + second * 1_000 + i as u64;
            open_auction(&mut node);
            let bytes = match (words.next().unwrap(), words.next()) {
                ("register", _) => append("xyz:E", "7", None),
                ("disable", _) => disable("xyz"),
                (what, Some(coin)) => halt(&format!("xyz:{coin}"), what == "halt"),
                _ => panic!("{step}"),
            };
            let (status, state) = result.split_once(" ~ ").unwrap();
            let expected = match status.split(' ').next().unwrap() {
                "ok" => Applied,
                tag => Rejected(u16::from_str_radix(&tag[2..], 16).unwrap()),
            };
            apply(&mut node, OWNER, ms, bytes, expected);
            if step.contains("halt") {
                halts.push((second, ms));
            }
            check(&node, state, &halts, step);
            node = home.reopen(node);
            check(&node, state, &halts, step);
            steps_run += 1;
        }
    }
    assert_eq!(steps_run, 47);
}

#[test]
fn named_spot_quote_actions_share_the_checkpoint_and_collateral_map() {
    let home = Home::new("collateral");
    let mut node = home.engine();
    let create = || {
        wire(PerpDeploy::RegisterAsset(RegisterAsset {
            max_gas: None,
            asset_request: AssetRequest {
                coin: "xyz:BTC",
                sz_decimals: 2,
                oracle_px: "10.5",
                margin_table_id: 1,
                only_isolated: true,
            },
            dex: "xyz",
            schema: Some(DexSchema {
                full_name: "Quote pair",
                collateral_token: 1,
                oracle_updater: None,
                is_star: false,
            }),
        }))
    };
    apply(&mut node, OTHER, START, create(), Rejected(0xf0));
    apply(&mut node, OWNER, START + 1, quote(14), Applied);
    let mut node = home.reopen(node);
    assert_eq!(node.quote_tokens().unwrap().status[&1], 0);
    let when = node.quote_tokens().unwrap().first_enabled[&1];
    assert_eq!(
        node.deployment()
            .unwrap()
            .spot_market
            .as_ref()
            .unwrap()
            .pairs
            .pairs
            .len(),
        3
    );
    apply(&mut node, OTHER, START + 2, create(), Applied);
    let dex = metadata(&node, "xyz");
    apply(&mut node, OWNER, START + 3, quote(15), Applied);
    let node = home.reopen(node);
    assert_eq!(node.quote_tokens().unwrap().status[&1], 1);
    assert_eq!(node.quote_tokens().unwrap().first_enabled[&1], when);
    assert_eq!(
        node.deployment()
            .unwrap()
            .dex("xyz")
            .unwrap()
            .clearinghouse
            .collateral,
        1
    );
    assert_eq!(metadata(&node, "xyz"), dex);
}

#[test]
fn duplicate_unknown_and_unauthorized_attempts_keep_the_other_dex_unchanged() {
    let home = Home::new("rejections");
    let mut node = home.engine();
    apply(
        &mut node,
        OWNER,
        START,
        register("xyz", "xyz:NEW", true),
        Applied,
    );
    apply(
        &mut node,
        OTHER,
        START + 1,
        register("abc", "abc:BTC", true),
        Applied,
    );
    let before = rows(&node);
    for (index, (user, body, tag)) in [
        (OWNER, register("xyz", "xyz:NEW", true), 0x156),
        (OTHER, register("xyz", "xyz:NEW", true), 0x156),
        (OWNER, register("qq", "qq:MORE", true), 0xf0),
        (OWNER, register("xyz", "xyz:NEW", false), 0x3e),
        (OWNER, register("zzz", "zzz:BAD", false), 0x156),
        (OTHER, register("xyz", "xyz:MORE", false), 0xf4),
        (OTHER, halt("xyz:NEW", true), 0xf4),
        (OWNER, halt("xyz:BAD", true), 0x68),
        (OTHER, disable("xyz"), 0xf4),
        (OWNER, disable("missing"), 0x156),
        (OWNER, disable(""), 0xf4),
        (OWNER, append("abc:BAD", "10", None), 0x156),
        (OWNER, append("xyz:BAD!", "10", None), 0xf0),
        (OWNER, append("xyz:NEW2", "bad", None), 0xb0),
        (OWNER, append("xyz:NEW2", "0.00005", None), 0x152),
        (
            OWNER,
            append("xyz:NEW2", "1", Some(0x0ccc_cccc_cccc_cccc)),
            0x154,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        apply(
            &mut node,
            user,
            START + 2 + index as u64,
            body,
            Rejected(tag),
        );
        assert_eq!(rows(&node), before, "row {index}");
    }
    assert_eq!(rows(&home.reopen(node)), before);
}

#[test]
fn admission_resolves_two_hops_before_selection_and_keeps_the_original_caller() {
    let home = Home::new("routes");
    let mut node = home.engine();
    let alias = [0xab; 20];
    let inputs = &mut node.ledgers.deployment.as_mut().unwrap().inputs;
    for (vault, leader) in [(OWNER, alias), (alias, OTHER), (OTHER, [0xbb; 20])] {
        node.ledgers.vaults.insert(vault, leader, "test", false);
    }
    node.ledgers.restricted.insert(OTHER);
    inputs.classes.insert(OWNER, 4);
    let create = || register("xyz", "xyz:NEW", true);
    apply(&mut node, OWNER, START, disable("missing"), Rejected(0x120));
    apply(&mut node, OWNER, START + 1, quote(14), Rejected(0x120));
    let inputs = &mut node.ledgers.deployment.as_mut().unwrap().inputs;
    node.ledgers.restricted.clear();
    inputs.deployment_classes.remove(&OTHER);
    apply(
        &mut node,
        OWNER,
        START + 2,
        disable("missing"),
        Rejected(0x156),
    );
    apply(&mut node, OWNER, START + 3, create(), Rejected(0x36));
    node.ledgers
        .deployment
        .as_mut()
        .unwrap()
        .inputs
        .deployment_classes
        .insert(OTHER, Some(false));
    apply(&mut node, OWNER, START + 4, create(), Rejected(0x1a0));
    node.ledgers
        .deployment
        .as_mut()
        .unwrap()
        .inputs
        .deployment_classes
        .insert(OTHER, None);
    apply(&mut node, OWNER, START + 5, create(), Rejected(0x185));
    let mut node = home.reopen(node);
    let inputs = &mut node.ledgers.deployment.as_mut().unwrap().inputs;
    assert_eq!(inputs.deployment_classes[&OWNER], None);
    assert_eq!(inputs.deployment_classes[&OTHER], Some(true));
    inputs.classes.insert(OWNER, 2);
    apply(&mut node, OWNER, START + 6, create(), Rejected(0x180));
    node.ledgers
        .deployment
        .as_mut()
        .unwrap()
        .inputs
        .classes
        .remove(&OWNER);
    apply(&mut node, OWNER, START + 7, create(), Applied);
    let DexMetadata::Hip3 { schema, .. } = &node.deployment().unwrap().dex("xyz").unwrap().metadata
    else {
        unreachable!()
    };
    assert_eq!(schema.deployer, OWNER);
}

#[test]
fn signed_fee_recipient_is_checked_and_survives_restart() {
    let home = Home::new("fee-recipient");
    let mut node = home.engine();
    let (user, stranger, vault) = ([0x31; 20], [0x32; 20], [0x33; 20]);
    let set = |dex, fee_recipient| {
        wire(PerpDeploy::SetFeeRecipient(FeeRecipient {
            dex,
            fee_recipient,
        }))
    };
    let recipient = |node: &NodeEngine, name: &str| {
        let row = node.deployment().unwrap().dex(name).unwrap();
        let DexMetadata::Hip3 { schema, .. } = &row.metadata else {
            unreachable!()
        };
        schema.fee_recipient
    };
    let create = |dex, coin| register(dex, coin, true);
    apply(&mut node, OWNER, START, create("xyz", "xyz:NEW"), Applied);
    apply(&mut node, OTHER, START + 1, create("abc", "abc:BTC"), Applied);
    let abc = metadata(&node, "abc");
    for known in [user, vault, [0; 20]] {
        node.ledgers.spot.user_states.entry(known).or_default();
    }
    node.ledgers.vaults.insert(vault, OTHER, "test", false);
    let classes = &mut node.ledgers.deployment.as_mut().unwrap().inputs.classes;
    classes.extend([(user, 2), ([0; 20], 2)]);
    let before = rows(&node);
    for (index, (caller, body, tag)) in [
        (OWNER, set("missing", user), 0x156),
        (OWNER, set("", user), 0xf4),
        // The caller is checked before the recipient, which is checked before
        // its class.
        (OTHER, set("xyz", stranger), 0xf4),
        (OWNER, set("xyz", stranger), 0x179),
        (OWNER, set("xyz", vault), 0x179),
        (OWNER, set("xyz", user), 0x180),
    ]
    .into_iter()
    .enumerate()
    {
        apply(&mut node, caller, START + 2 + index as u64, body, Rejected(tag));
        assert_eq!(rows(&node), before, "row {index}");
    }
    // The class of the zero address is not read.
    apply(&mut node, OWNER, START + 8, set("xyz", [0; 20]), Applied);
    assert_eq!(recipient(&node, "xyz"), Some([0; 20]));
    let inputs = &mut node.ledgers.deployment.as_mut().unwrap().inputs;
    inputs.classes.insert(user, 1);
    apply(&mut node, OWNER, START + 9, set("xyz", user), Applied);
    let grant = SubDeployers {
        dex: "xyz",
        sub_deployers: vec![SubDeployer {
            variant: Permission::Dex(DexPermission::SetFeeRecipient),
            user: OTHER,
            allowed: true,
        }],
    };
    let grant = wire(PerpDeploy::SetSubDeployers(grant));
    apply(&mut node, OWNER, START + 10, grant, Applied);
    let mut node = home.reopen(node);
    assert_eq!(recipient(&node, "xyz"), Some(user));
    // The delegate can change it after the restart.
    apply(&mut node, OTHER, START + 11, set("xyz", OTHER), Applied);
    let node = home.reopen(node);
    assert_eq!(recipient(&node, "xyz"), Some(OTHER));
    assert_eq!(metadata(&node, "abc"), abc);
}

#[test]
fn delegate_requires_the_owners_stake_but_pays_from_its_own_spot_entry() {
    let home = Home::new("delegate");
    let mut node = home.engine();
    let change = |allowed| {
        wire(PerpDeploy::SetSubDeployers(SubDeployers {
            dex: "xyz",
            sub_deployers: vec![SubDeployer {
                variant: Permission::Dex(DexPermission::RegisterAsset),
                user: OTHER,
                allowed,
            }],
        }))
    };
    apply(
        &mut node,
        OWNER,
        START,
        register("xyz", "xyz:NEW", true),
        Applied,
    );
    apply(
        &mut node,
        OTHER,
        START + 1,
        append("xyz:TWO", "10", None),
        Rejected(0xf4),
    );
    apply(&mut node, OWNER, START + 2, change(true), Applied);
    node.ledgers
        .withdrawals
        .user_balances
        .insert(OWNER, UNIT - 1);
    apply(
        &mut node,
        OTHER,
        START + 3,
        append("xyz:TWO", "10", None),
        Rejected(0x11a),
    );
    node.ledgers.withdrawals.user_balances.insert(OWNER, UNIT);
    node.ledgers.withdrawals.user_balances.remove(&OTHER);
    apply(
        &mut node,
        OTHER,
        START + 4,
        append("xyz:TWO", "10", None),
        Applied,
    );
    apply(
        &mut node,
        OTHER,
        START + 5,
        append("xyz:THREE", "10", None),
        Applied,
    );
    let mut node = home.reopen(node);
    let before = rows(&node);
    let fourth = || append("xyz:FOUR", "10", Some(0));
    apply(
        &mut node,
        OTHER,
        START + 6,
        append("xyz:FOUR", "10", None),
        Rejected(0x18c),
    );
    // The preflight lookup must follow the caller just like the late
    // transfer. Give only one of the two addresses enough funds at a time.
    let fund = |node: &mut NodeEngine, user, total, hold| {
        let balance = node
            .ledgers
            .spot
            .user_states
            .get_mut(&user)
            .unwrap()
            .entry(0)
            .or_default();
        balance.total = total;
        balance.hold = hold;
    };
    fund(&mut node, OWNER, 380, 80);
    fund(&mut node, OTHER, 1, 0);
    apply(&mut node, OTHER, START + 7, fourth(), Rejected(0x18f));
    assert_eq!(rows(&node), before);
    assert_eq!(node.ledgers.spot.user_states[&OWNER][&0].total, 380);
    fund(&mut node, OWNER, 1, 0);
    fund(&mut node, OTHER, 380, 80);
    apply(&mut node, OTHER, START + 8, fourth(), Applied);
    assert_eq!(node.ledgers.spot.user_states[&OTHER][&0].total, 80);
    assert_eq!(node.ledgers.spot.user_states[&OTHER][&0].hold, 80);
    assert_eq!(node.ledgers.spot.user_states[&OWNER][&0].total, 1);
    assert_eq!(node.ledgers.spot.token_fees_collected[&0], 300);
    let mut node = home.reopen(node);
    let row = node.deployment().unwrap().dex("xyz").unwrap();
    let DexMetadata::Hip3 { state, .. } = &row.metadata else {
        unreachable!()
    };
    assert_eq!(row.asset_entries.len(), 4);
    assert_eq!(state.n_reserve_deployments_used, 1);
    apply(&mut node, OWNER, START + 9, change(false), Applied);
    apply(
        &mut node,
        OTHER,
        START + 10,
        append("xyz:FIVE", "10", None),
        Rejected(0xf4),
    );
}

#[test]
fn corrupt_schema_and_noncanonical_tail_cannot_replace_live_rows() {
    let home = Home::new("schema");
    let mut node = home.engine();
    apply(
        &mut node,
        OWNER,
        START,
        register("xyz", "xyz:NEW", true),
        Applied,
    );
    apply(
        &mut node,
        OTHER,
        START + 1,
        register("abc", "abc:BTC", true),
        Applied,
    );
    let original = node.ledgers.encode();
    let root = node.abci_state_root();
    let first = metadata(&node, "xyz");
    let second = metadata(&node, "abc");
    for row in [&first, &second] {
        let at = original.windows(row.len()).position(|v| v == row).unwrap();
        let schema = row.windows(9).position(|w| w == b"full_name").unwrap();
        for byte in [b'x', 0xff] {
            let mut altered = original.clone();
            altered[at + schema] = byte;
            let error = Ledgers::decode(CHAIN, &altered).err().unwrap();
            assert!(error.contains("DEX metadata"), "{error}");
        }
        assert!(Ledgers::decode(CHAIN, &original[..at + row.len() - 1]).is_err());
    }
    let mut duplicate = original.clone();
    let slot = duplicate
        .windows(second.len())
        .position(|v| v == second)
        .unwrap();
    let name = second.windows(3).position(|w| w == b"abc").unwrap();
    duplicate[slot + name..slot + name + 3].copy_from_slice(b"xyz");
    let asset = duplicate[slot + second.len()..]
        .windows(7)
        .position(|w| w == b"abc:BTC")
        .unwrap();
    let start = slot + second.len() + asset;
    duplicate[start..start + 3].copy_from_slice(b"xyz");
    assert!(
        Ledgers::decode(CHAIN, &duplicate)
            .err()
            .unwrap()
            .contains("DuplicateDexName")
    );
    assert!(Ledgers::decode(CHAIN, &[&original[..], &[0]].concat()).is_err());
    assert_eq!(node.ledgers.encode(), original);
    assert_eq!(node.compute_state_root().unwrap(), root);
}

#[test]
fn missing_inputs_refuse_the_block_and_restore_replay_and_account_class() {
    let home = Home::new("refuse");
    let mut node = home.engine();
    let create = register("xyz", "xyz:NEW", true);
    node.ledgers.deployment.as_mut().unwrap().spot_market = None;
    let failed = block(&mut node, OWNER, START, &create);
    let bytes = node.ledgers.encode();
    let root = node.abci_state_root();
    assert!(matches!(
        node.apply_block(failed),
        Err(EngineError::BlockActions(_))
    ));
    assert_eq!(node.ledgers.encode(), bytes);
    assert_eq!(node.abci_state_root(), root);
    assert_eq!(node.latest_height(), 0);
    node.set_deployment(None);
    let old = node.ledgers.encode();
    assert_eq!(Ledgers::decode(CHAIN, &old).unwrap().encode(), old);
    let unknown = block(&mut node, OWNER, START, &create);
    assert!(matches!(
        node.apply_block(unknown),
        Err(EngineError::BlockActions(_))
    ));
    assert!(node.deployment().is_none());
}

#[test]
fn signed_register_spot_links_the_pair_and_persists_its_book() {
    use action_wire::user::nested::SpotDeploy;
    let home = Home::new("pair");
    let mut node = home.engine();
    let mut token = node.ledgers.spot.tokens[1].clone();
    token.name = "B".to_string();
    node.ledgers.spot.tokens.push(token);
    node.ledgers
        .deployment
        .as_mut()
        .unwrap()
        .spot_market
        .as_mut()
        .unwrap()
        .pairs
        .tokens
        .push(crate::spot_pairs::PairToken {
            deployer: Some(OWNER),
            ..Default::default()
        });
    let pair = || {
        NestedAction::SpotDeploy(SpotDeploy::RegisterSpot { tokens: (3, 0) })
            .encode(ContainerMode::Map)
            .unwrap()
    };
    apply(&mut node, OWNER, START, pair(), Applied);
    let node = home.reopen(node);
    let market = node.deployment().unwrap().spot_market.as_ref().unwrap();
    assert_eq!(market.pairs.tokens[3].listed, vec![2]);
    assert_eq!(
        (market.pairs.pairs[2].base, market.pairs.pairs[2].quote),
        (3, 0)
    );
    assert_eq!(market.pairs.books[2].px, 1_000_000);
    assert!(!market.reserves.contains_key(&2));
}

#[test]
fn last_permitted_pdi_and_first_refused_pdi_survive_restart() {
    use crate::perp_deploy::{Block, Request};
    use dex_registry::registry::{DexNameStatus, check_dex_short_name};

    let home = Home::new("limit");
    let mut node = home.engine();
    // Fill every preceding slot via the same request decoder and registration
    // path. Main at PDI 0 counts towards the 0x7d0 comparison.
    let l = &mut node.ledgers;
    let d = l.deployment.as_mut().unwrap();
    let block = Block {
        effective_user: OWNER,
        staking_links: &l.staking_links,
        chain: CHAIN,
        now: crate::perp_ledger::exchange_time(START).unwrap(),
        perps: &l.perps,
        sub_accounts: &l.sub_accounts,
        volumes: &Default::default(),
        withdrawals: &l.withdrawals,
        delegations: &l.delegations,
        validators: &l.l1_validators,
        main: &Default::default(),
        vaults: &Default::default(),
    };
    let names = (0_u32..26_u32.pow(3))
        .map(|i| {
            let letter = |n: u32| (b'a' + (n % 26) as u8) as char;
            format!("q{}{}{}", letter(i / 676), letter(i / 26), letter(i))
        })
        .filter(|name| check_dex_short_name(name) == DexNameStatus::Accepted);
    for (id, name) in names.take(1998).enumerate() {
        let mut user = [0x39; 20];
        user[..8].copy_from_slice(&(id as u64).to_le_bytes());
        d.inputs.deployment_classes.insert(user, None);
        // Use a separate withdrawal snapshot for each synthetic account.
        let mut withdrawals = node115_staking::withdrawal_queue::WithdrawalQueueState::default();
        withdrawals.user_balances.insert(user, UNIT);
        let input = Block {
            effective_user: user,
            withdrawals: &withdrawals,
            ..block
        };
        let request = register(&name, &format!("{name}:A"), true);
        let status = d.apply(
            Request::decode(&request).unwrap(),
            user,
            &input,
            &mut l.spot,
            l.quote_tokens.as_ref(),
        );
        assert_eq!(status, Ok(Ok(())), "{id} {name}");
    }
    assert_eq!(d.hip3_dexes().count(), 1998);
    d.inputs.deployment_classes.insert(OTHER, Some(true));
    apply(
        &mut node,
        OWNER,
        START,
        register("xyz", "xyz:B", true),
        Applied,
    );
    let before = rows(&node);
    apply(
        &mut node,
        OTHER,
        START + 1,
        register("abc", "abc:C", true),
        Rejected(0xf0),
    );
    assert_eq!(rows(&node), before);
    let node = home.reopen(node);
    let d = node.deployment().unwrap();
    assert_eq!(d.hip3_dexes().count(), 1999);
    assert!(d.dex("abc").is_none());
    assert_eq!(d.dex("qaaa").unwrap().pdi, Pdi(1));
    let last = d.dex("xyz").unwrap();
    assert_eq!(last.pdi, Pdi(1999));
    assert_eq!(last.asset_entries[0].word_110, 19_990_000);
}

#[test]
fn dynamic_fee_at_the_bucket_edge_and_late_hold_rejection() {
    let home = Home::new("auction");
    let mut node = home.engine();
    let mut auction = inputs().auction.unwrap();
    auction.bucket_id += 1;
    auction.context.tag = 0;
    node.ledgers.deployment.as_mut().unwrap().inputs.auction = Some(auction);
    node.ledgers
        .spot
        .user_states
        .get_mut(&OWNER)
        .unwrap()
        .entry(0)
        .or_default()
        .total = 1000;
    apply(
        &mut node,
        OWNER,
        START,
        register("xyz", "xyz:ONE", true),
        Applied,
    );
    apply(
        &mut node,
        OWNER,
        START + 1,
        append("xyz:TWO", "1", None),
        Applied,
    );
    apply(
        &mut node,
        OWNER,
        START + 2,
        append("xyz:THREE", "1", None),
        Applied,
    );
    let before = rows(&node);
    apply(
        &mut node,
        OWNER,
        START + 999,
        append("xyz:FOUR", "1", Some(1000)),
        Rejected(0x18d),
    );
    apply(
        &mut node,
        OWNER,
        START + 1000,
        append("xyz:FOUR", "1", Some(999)),
        Rejected(0x18e),
    );
    assert_eq!(rows(&node), before);
    // The instant at the start of the next slot quotes exactly 1,000.
    let a = node
        .ledgers
        .deployment
        .as_mut()
        .unwrap()
        .inputs
        .auction
        .as_mut()
        .unwrap();
    a.bucket_id += 1;
    apply(
        &mut node,
        OWNER,
        START + 2000,
        append("xyz:FOUR", "1", Some(1000)),
        Applied,
    );
    let mut node = home.reopen(node);
    let a = node.deployment().unwrap().inputs.auction.unwrap().context;
    assert_eq!((a.tag, a.price), (1, 1000));
    assert_eq!(node.ledgers.spot.user_states[&OWNER][&0].total, 0);
    assert_eq!(node.ledgers.spot.token_fees_collected[&0], 1000);
    apply(
        &mut node,
        OWNER,
        START + 2001,
        append("xyz:FIVE", "1", None),
        Rejected(0x18c),
    );
    // A zero price passes the affordability read even with an absent
    // token. Transfer still checks the index *after* the asset was added.
    let a = node
        .ledgers
        .deployment
        .as_mut()
        .unwrap()
        .inputs
        .auction
        .as_mut()
        .unwrap();
    a.context.price = 0;
    a.context.token = 99;
    apply(
        &mut node,
        OWNER,
        START + 2002,
        append("xyz:FIVE", "1", Some(0)),
        Rejected(0x18f),
    );
    let node = home.reopen(node);
    let row = node.deployment().unwrap().dex("xyz").unwrap();
    assert_eq!(row.asset_entries.len(), 5);
    let DexMetadata::Hip3 { state, .. } = &row.metadata else {
        unreachable!()
    };
    assert_eq!(state.n_reserve_deployments_used, 0);
    assert!(!node.ledgers.spot.token_fees_collected.contains_key(&99));
}

#[test]
fn finalized_links_and_all_subaccount_volumes_precede_unknown_spot_data() {
    use crate::perp_deploy::{Block, Request};
    use action_dispatch::schedule_cancel::{Volume, Volumes};
    use node115_staking::link_staking_state::Link;

    let home = Home::new("stake-admission");
    let mut node = home.engine();
    node.ledgers.deployment.as_mut().unwrap().spot_market = None;
    node.ledgers.staking_links.insert(
        OWNER,
        Link {
            tag: 1,
            peer: OTHER,
        },
    );
    node.ledgers.staking_links.insert(
        OTHER,
        Link {
            tag: 2,
            peer: OWNER,
        },
    );
    for (offset, user) in [OWNER, OTHER].into_iter().enumerate() {
        apply(
            &mut node,
            user,
            START + offset as u64,
            register("xyz", "xyz:X", true),
            Rejected(0x118),
        );
    }
    let mut node = home.reopen(node);
    let l = &mut node.ledgers;
    l.sub_accounts = crate::sub_accounts::SubAccounts::sample();
    let user = [148; 20];
    l.staking_links.insert(
        user,
        Link {
            tag: 0,
            peer: OTHER,
        },
    );
    let d = l.deployment.as_mut().unwrap();
    d.inputs.deployment_classes.insert(user, None);
    let mut volumes = Volumes::default();
    let volume = |scaled| Volume {
        scaled,
        raw: u64::MAX,
    };
    volumes
        .perpetual
        .push([(user, volume(1_999_999_999)), ([151; 20], volume(1))].into());
    let mut attempt = |volumes: &Volumes| {
        let block = Block {
            chain: CHAIN,
            effective_user: user,
            staking_links: &l.staking_links,
            now: crate::perp_ledger::exchange_time(START).unwrap(),
            perps: &l.perps,
            sub_accounts: &l.sub_accounts,
            volumes,
            withdrawals: &l.withdrawals,
            delegations: &l.delegations,
            validators: &l.l1_validators,
            main: &Default::default(),
            vaults: &Default::default(),
        };
        let request = Request::decode(&register("xyz", "xyz:X", true)).unwrap();
        d.apply(request, user, &block, &mut l.spot, None)
    };
    // At exactly 0x77359400, the pending link and the cap both
    // pass, so we reach the missing input. One more unit fails first.
    assert_eq!(
        attempt(&volumes),
        Err("unknown deployment spot pairs".into())
    );
    volumes.spot.insert([149; 20], volume(1));
    assert_eq!(attempt(&volumes), Ok(Err(0x119)));
    volumes.spot.insert([151; 20], volume(u64::MAX));
    assert_eq!(attempt(&volumes), Ok(Err(0x119)));
    assert_eq!(d.hip3_dexes().count(), 0);
}

#[test]
fn canonical_checkpoint_still_requires_distinct_owners_and_valid_spot_indices() {
    let home = Home::new("indices");
    let mut node = home.engine();
    apply(
        &mut node,
        OWNER,
        START,
        register("xyz", "xyz:A", true),
        Applied,
    );
    apply(
        &mut node,
        OTHER,
        START + 1,
        register("abc", "abc:B", true),
        Applied,
    );
    let mut ledger = node.ledgers.encode();
    let old = metadata(&node, "abc");
    let mut invalid = dex_registry::reload::decode_exact(&old).unwrap();
    let DexMetadata::Hip3 { schema, .. } = &mut invalid else {
        unreachable!()
    };
    schema.deployer = OWNER;
    let mut bytes = Vec::new();
    invalid.encode_msgpack(WireMode::Map, &mut bytes);
    assert_eq!(bytes.len(), old.len());
    let index = ledger.windows(old.len()).position(|v| v == old).unwrap();
    ledger[index..index + bytes.len()].copy_from_slice(&bytes);
    assert_eq!(
        Ledgers::decode(CHAIN, &ledger).err().as_deref(),
        Some("duplicate HIP-3 deployer")
    );

    let mut node = home.reopen(node);
    let market = node
        .ledgers
        .deployment
        .as_mut()
        .unwrap()
        .spot_market
        .as_mut()
        .unwrap();
    market.pairs.pairs[0].quote = 3;
    let error = Ledgers::decode(CHAIN, &node.ledgers.encode())
        .err()
        .unwrap();
    assert!(error.contains("unknown token"), "{error}");
    let market = node
        .ledgers
        .deployment
        .as_mut()
        .unwrap()
        .spot_market
        .as_mut()
        .unwrap();
    market.pairs.pairs[0].quote = 0;
    market.pairs.tokens[1].listed.push(0);
    let error = Ledgers::decode(CHAIN, &node.ledgers.encode())
        .err()
        .unwrap();
    assert!(error.contains("inconsistent pair listing"), "{error}");
}

fn spot_wire(operation: action_wire::user::nested::SpotDeploy<'_>) -> Vec<u8> {
    NestedAction::SpotDeploy(operation)
        .encode(ContainerMode::Map)
        .unwrap()
}

fn token_auction(node: &mut NodeEngine, fee_token: usize, price: u64) {
    use crate::spot_token_deployment::SpotTokenInputs;
    use action_dispatch::gossip_bid::Slot;
    node.ledgers.deployment.as_mut().unwrap().spot_tokens = Some(SpotTokenInputs {
        auction: Some(Slot {
            bucket_millis: 1000,
            bucket_id: START / 1000,
            start_price: price,
            floor: price,
            token: fee_token,
            ..Default::default()
        }),
        reservations: [("BETA".into(), OWNER)].into(),
        ..Default::default()
    });
}

#[test]
fn signed_token_listing_fee_share_quote_and_dex_use_the_same_token() {
    use action_wire::user::nested::{SpotDeploy, TokenSpec};
    use node115_token_id::token_id;
    let home = Home::new("token-dex");
    let mut node = home.engine();
    token_auction(&mut node, 0, 100);
    node.ledgers
        .spot
        .user_states
        .get_mut(&OWNER)
        .unwrap()
        .entry(0)
        .or_default()
        .total = 120;
    let token = |max_gas, full_name| {
        spot_wire(SpotDeploy::RegisterToken2 {
            spec: TokenSpec {
                name: "BETA",
                sz_decimals: 2,
                wei_decimals: 8,
            },
            max_gas,
            full_name: Some(full_name),
        })
    };
    let long = "X".repeat(101);
    let before = rows(&node);
    apply(&mut node, OWNER, START, token(99, "Beta"), Rejected(0x18e));
    apply(
        &mut node,
        OWNER,
        START + 1,
        token(100, &long),
        Rejected(0x158),
    );
    apply(
        &mut node,
        OWNER,
        START + 2,
        token(100, &long[..51]),
        Rejected(0xee),
    );
    assert_eq!(before, rows(&node));
    assert_eq!(node.ledgers.spot.tokens.len(), 3);
    assert!(node.ledgers.token_ids.is_empty());
    apply(&mut node, OWNER, START + 3, token(100, "Beta"), Applied);
    let mut node = home.reopen(node);
    let id = token_id(
        &node115_token_id::TokenSpec {
            name: "BETA",
            sz_decimals: 2,
            wei_decimals: 8,
        },
        3,
    )
    .unwrap();
    assert_eq!(node.ledgers.token_ids.get(&id), Some(&3));
    assert_eq!(node.ledgers.spot.tokens[3].name, "BETA");
    assert_eq!(node.ledgers.spot.user_balance(&OWNER, 0).total, 20);
    assert_eq!(node.ledgers.spot.token_fees_collected[&0], 100);
    let tokens = node.deployment().unwrap().spot_tokens.as_ref().unwrap();
    assert!(!tokens.reservations.contains_key("BETA"));
    assert_eq!(tokens.registrations[&3].full_name.as_deref(), Some("Beta"));
    assert_eq!(tokens.registrations[&3].gas_wei, 100);
    assert_eq!(tokens.auction.as_ref().unwrap().paid, Some(100));
    let pair = || spot_wire(SpotDeploy::RegisterSpot { tokens: (3, 0) });
    let enable = || spot_wire(SpotDeploy::EnableQuoteToken { token: 3 });
    let share = |text| {
        spot_wire(SpotDeploy::SetDeployerTradingFeeShare {
            token: 3,
            share: text,
        })
    };
    apply(&mut node, OWNER, START + 4, enable(), Rejected(0xee));
    apply(&mut node, OTHER, START + 5, pair(), Rejected(0xef));
    apply(&mut node, OWNER, START + 6, pair(), Applied);
    apply(&mut node, OWNER, START + 7, enable(), Rejected(0xee));
    // Signed registration creates no orders. Supply the two-sided test book
    // used by the quote band checks before exercising that path.
    let book = node.ledgers.books.get(&10_000).unwrap().clone();
    *node.ledgers.books.entry_or_default(10_002) = book;
    apply(&mut node, OWNER, START + 8, enable(), Rejected(0xee));
    assert!(!node.quote_tokens().unwrap().status.contains_key(&3));
    let before = rows(&node);
    apply(&mut node, OTHER, START + 9, share("bad"), Rejected(0xef));
    apply(&mut node, OWNER, START + 10, share("bad"), Rejected(0x13b));
    apply(&mut node, OWNER, START + 11, share("100%"), Rejected(0xee));
    assert_eq!(rows(&node), before);
    apply(&mut node, OWNER, START + 12, share("1.234%"), Applied);
    let mut node = home.reopen(node);
    let market = node.deployment().unwrap().spot_market.as_ref().unwrap();
    assert_eq!(market.pairs.tokens[3].deployer_trading_fee_share, 1234);
    assert_eq!(market.pairs.tokens[3].listed, [2]);
    apply(&mut node, OWNER, START + 13, share("0%"), Applied);
    apply(&mut node, OWNER, START + 14, enable(), Applied);
    let mut node = home.reopen(node);
    let market = node.deployment().unwrap().spot_market.as_ref().unwrap();
    assert_eq!(node.quote_tokens().unwrap().status[&3], 0);
    assert_eq!(
        (market.pairs.pairs[3].base, market.pairs.pairs[3].quote),
        (2, 3)
    );
    let create = |dex, coin| {
        wire(PerpDeploy::RegisterAsset(RegisterAsset {
            max_gas: None,
            asset_request: AssetRequest {
                coin,
                sz_decimals: 2,
                oracle_px: "10",
                margin_table_id: 1,
                only_isolated: true,
            },
            dex,
            schema: Some(DexSchema {
                full_name: "Beta collateral",
                collateral_token: 3,
                oracle_updater: None,
                is_star: false,
            }),
        }))
    };
    // The reserved name still fails on supported collateral.
    apply(
        &mut node,
        OTHER,
        START + 15,
        create("usd", "usd:AAA"),
        Rejected(0xf0),
    );
    assert!(node.deployment().unwrap().dex("usd").is_none());
    apply(
        &mut node,
        OTHER,
        START + 16,
        create("xyz", "xyz:AAA"),
        Applied,
    );
    let node = home.reopen(node);
    assert_eq!(
        node.deployment()
            .unwrap()
            .dex("xyz")
            .unwrap()
            .clearinghouse
            .collateral,
        3
    );
    assert_eq!(node.ledgers.token_ids[&id], 3);
}

#[test]
fn signed_token_late_fee_rejection_keeps_id_but_does_not_close_auction() {
    use action_wire::user::nested::{SpotDeploy, TokenSpec};
    let home = Home::new("token-late-fee");
    let mut node = home.engine();
    token_auction(&mut node, 4, 0);
    let token = spot_wire(SpotDeploy::RegisterToken(TokenSpec {
        name: "BETA",
        sz_decimals: 2,
        wei_decimals: 8,
    }));
    apply(&mut node, OWNER, START, token, Rejected(0x18f));
    let node = home.reopen(node);
    assert_eq!(node.ledgers.spot.tokens[3].name, "BETA");
    assert_eq!(
        node.ledgers.token_ids.values().copied().collect::<Vec<_>>(),
        [3]
    );
    assert!(node.ledgers.spot.token_fees_collected.is_empty());
    let tokens = node.deployment().unwrap().spot_tokens.as_ref().unwrap();
    assert_eq!(tokens.registrations[&3].gas_token, 4);
    assert_eq!(tokens.auction.as_ref().unwrap().paid, None);
    assert!(!tokens.reservations.contains_key("BETA"));
}

fn caps(entries: &[(&str, Option<u64>)]) -> Vec<u8> {
    wire(PerpDeploy::SetOpenInterestCaps(entries.to_vec()))
}

#[test]
fn signed_caps_group_before_authorization_and_resolve_before_writing() {
    use dex_registry::registry::{OI_CAP_LIMIT, OI_CAP_MIN};
    let home = Home::new("caps");
    let mut node = home.engine();
    apply(
        &mut node,
        OWNER,
        START,
        register("xyz", "xyz:TWO", true),
        Applied,
    );
    apply(
        &mut node,
        OWNER,
        START + 1,
        append("xyz:ONE", "8", None),
        Applied,
    );
    apply(
        &mut node,
        OTHER,
        START + 2,
        register("abc", "abc:NEW", true),
        Applied,
    );
    let xyz = metadata(&node, "xyz");
    let abc = metadata(&node, "abc");
    let low = Some(OI_CAP_MIN - 1);
    let high = Some(OI_CAP_LIMIT);
    for (i, (data, tag)) in [
        (caps(&[]), 0xf8),
        (caps(&[("xyz:TWO", low), ("abc:NEW", None)]), 0xf8),
        (caps(&[("xyz:TWO", low), ("zzz:NEW", None)]), 0x156),
        (caps(&[("xyz:MISSING", low)]), 0x68),
        (caps(&[(&"Q".repeat(101), None)]), 0x158),
        (caps(&[("xyz:TWO", low)]), 0xf4),
    ]
    .into_iter()
    .enumerate()
    {
        apply(&mut node, OTHER, START + 3 + i as u64, data, Rejected(tag));
        assert_eq!(metadata(&node, "xyz"), xyz);
        assert_eq!(metadata(&node, "abc"), abc);
    }
    let grant = wire(PerpDeploy::SetSubDeployers(SubDeployers {
        dex: "xyz",
        sub_deployers: vec![SubDeployer {
            variant: Permission::Dex(DexPermission::SetOpenInterestCaps),
            user: OTHER,
            allowed: true,
        }],
    }));
    apply(&mut node, OWNER, START + 9, grant, Applied);
    let before = metadata(&node, "xyz");
    // Byte order visits ONE before TWO, opposite the incoming wire list
    // and the local order in which the assets were registered.
    apply(
        &mut node,
        OTHER,
        START + 10,
        caps(&[("xyz:TWO", low), ("xyz:ONE", high)]),
        Rejected(0x154),
    );
    apply(
        &mut node,
        OTHER,
        START + 11,
        caps(&[("xyz:TWO", low), ("xyz:ONE", Some(OI_CAP_MIN))]),
        Rejected(0xf0),
    );
    assert_eq!(metadata(&node, "xyz"), before);
    apply(
        &mut node,
        OTHER,
        START + 12,
        caps(&[
            ("xyz:ONE", Some(OI_CAP_MIN)),
            ("xyz:TWO", Some(OI_CAP_LIMIT - 1)),
        ]),
        Applied,
    );
    let mut node = home.reopen(node);
    let dexs = node.deployment().unwrap();
    let DexMetadata::Hip3 { schema, .. } = &dexs.dex("xyz").unwrap().metadata else {
        unreachable!()
    };
    assert_eq!(
        schema.asset_to_oi_cap,
        [(10_000, OI_CAP_LIMIT - 1), (10_001, OI_CAP_MIN)].into()
    );
    apply(
        &mut node,
        OWNER,
        START + 13,
        caps(&[("xyz:TWO", None)]),
        Applied,
    );
    let mut node = home.reopen(node);
    let DexMetadata::Hip3 { schema, .. } = &node.deployment().unwrap().dex("xyz").unwrap().metadata
    else {
        unreachable!()
    };
    assert_eq!(schema.asset_to_oi_cap, [(10_001, OI_CAP_MIN)].into());
    assert_eq!(metadata(&node, "abc"), abc);
    apply(&mut node, OWNER, START + 14, halt("xyz:TWO", false), Applied);
    apply(&mut node, OWNER, START + 15, halt("xyz:ONE", false), Applied);
    apply(&mut node, OWNER, START + 16, halt("xyz:TWO", true), Applied);
    apply(
        &mut node,
        OWNER,
        START + 17,
        halt("xyz:ONE", true),
        Rejected(0x7d),
    );
    apply(
        &mut node,
        OWNER,
        START + 300_016,
        halt("xyz:ONE", true),
        Applied,
    );
    apply(&mut node, OWNER, START + 300_017, disable("xyz"), Applied);
    apply(
        &mut node,
        OWNER,
        START + 300_018,
        caps(&[("xyz:TWO", low)]),
        Rejected(0x178),
    );
}

#[test]
fn signed_margin_modes_apply_as_a_whole_and_survive_restart() {
    use MarginMode::{NoCross, Normal, StrictIsolated};
    let home = Home::new("margin-modes");
    let mut node = home.engine();
    let set = |entries: &[(&'static str, MarginMode)]| {
        wire(PerpDeploy::SetMarginModes(entries.to_vec()))
    };
    let modes = |node: &NodeEngine| {
        let row = node.deployment().unwrap().dex("xyz").unwrap();
        let records = &row.clearinghouse.house.metadata.assets.records;
        records.iter().map(|r| r.flag).collect::<Vec<_>>()
    };
    apply(&mut node, OWNER, START, register("xyz", "xyz:ONE", true), Applied);
    apply(&mut node, OWNER, START + 1, append("xyz:TWO", "8", None), Applied);
    let normal = wire(PerpDeploy::RegisterAsset2(RegisterAsset2 {
        max_gas: None,
        asset_request: AssetRequest2 {
            coin: "xyz:WIDE",
            sz_decimals: 2,
            oracle_px: "8",
            margin_table_id: 50,
            margin_mode: Normal,
        },
        dex: "xyz",
        schema: None,
    }));
    apply(&mut node, OWNER, START + 2, normal, Applied);
    apply(&mut node, OTHER, START + 3, register("abc", "abc:NEW", true), Applied);
    assert_eq!(modes(&node), [2, 1, 0]);
    node.ledgers
        .perps
        .markets
        .push(crate::perp_ledger::PerpMarket {
            name: "BTC".into(),
            sz_decimals: 2,
            margin_table: 1,
            oracle_px: 10,
            mark_px: 10,
        });
    let before = rows(&node);
    let refused: [(Address, &[(&str, MarginMode)], u16); 11] = [
        (OWNER, &[], 0xf8),
        (OWNER, &[("xyz:ONE", NoCross), ("abc:NEW", NoCross)], 0xf8),
        (OWNER, &[("zzz:ONE", NoCross)], 0x156),
        (OWNER, &[("BTC", Normal)], 0xf4),
        (OWNER, &[("ETH", Normal)], 0x68),
        (OTHER, &[("xyz:MISSING", NoCross)], 0x68),
        (OTHER, &[("xyz:ONE", NoCross)], 0xf4),
        (OWNER, &[("xyz:WIDE", NoCross)], 0xf0),
        (OWNER, &[("xyz:WIDE", StrictIsolated)], 0xf0),
        // The entry of xyz:ONE passes first, and is still not written.
        (OWNER, &[("xyz:WIDE", NoCross), ("xyz:ONE", NoCross)], 0xf0),
        (OWNER, &[("xyz:ONE", NoCross), ("xyz:ZERO", Normal)], 0x68),
    ];
    for (index, (caller, entries, tag)) in refused.into_iter().enumerate() {
        apply(&mut node, caller, START + 4 + index as u64, set(entries), Rejected(tag));
        assert_eq!(rows(&node), before, "row {index}");
    }
    let swap = set(&[("xyz:TWO", StrictIsolated), ("xyz:ONE", NoCross)]);
    apply(&mut node, OWNER, START + 20, swap, Applied);
    let mut node = home.reopen(node);
    assert_eq!(modes(&node), [1, 2, 0]);
    // The global setting stops a change to normal margin only.
    let inputs = &mut node.ledgers.deployment.as_mut().unwrap().inputs;
    inputs.require_isolated = true;
    apply(&mut node, OWNER, START + 21, set(&[("xyz:TWO", Normal)]), Rejected(0xf0));
    apply(&mut node, OWNER, START + 22, set(&[("xyz:TWO", NoCross)]), Applied);
    let inputs = &mut node.ledgers.deployment.as_mut().unwrap().inputs;
    inputs.require_isolated = false;
    apply(&mut node, OWNER, START + 23, set(&[("xyz:ONE", Normal)]), Applied);
    // From normal there is no way back.
    apply(&mut node, OWNER, START + 24, set(&[("xyz:ONE", NoCross)]), Rejected(0xf0));
    let node = home.reopen(node);
    assert_eq!(modes(&node), [0, 1, 0]);
}

#[test]
fn signed_funding_values_apply_as_a_whole_and_survive_restart() {
    use dex_registry::registry::funding::FundingSetting::{self, Clamp, InterestRate, Multiplier};
    let set = |setting, entries: &[(&'static str, &'static str)]| {
        let entries = entries.to_vec();
        wire(match setting {
            Multiplier => PerpDeploy::SetFundingMultipliers(entries),
            InterestRate => PerpDeploy::SetFundingInterestRates(entries),
            Clamp => PerpDeploy::SetFundingClamps(entries),
        })
    };
    let values = |node: &NodeEngine, dex: &str, setting: FundingSetting| {
        let row = node.deployment().unwrap().dex(dex).unwrap();
        row.clearinghouse.funding.entries(setting).to_vec()
    };
    let home = Home::new("funding-values");
    let mut node = home.engine();
    apply(
        &mut node,
        OWNER,
        START,
        register("xyz", "xyz:ONE", true),
        Applied,
    );
    apply(
        &mut node,
        OWNER,
        START + 1,
        append("xyz:TWO", "8", None),
        Applied,
    );
    apply(
        &mut node,
        OTHER,
        START + 2,
        register("abc", "abc:NEW", true),
        Applied,
    );
    node.ledgers
        .perps
        .markets
        .push(crate::perp_ledger::PerpMarket {
            name: "BTC".into(),
            sz_decimals: 2,
            margin_table: 1,
            oracle_px: 10,
            mark_px: 10,
        });
    let before = rows(&node);
    let refused: [(Address, FundingSetting, &[(&str, &str)], u16); 15] = [
        (OWNER, Multiplier, &[], 0xf8),
        (OWNER, Clamp, &[("xyz:ONE", "0"), ("abc:NEW", "0")], 0xf8),
        (OWNER, Clamp, &[("zzz:ONE", "0")], 0x156),
        (OWNER, InterestRate, &[("BTC", "0")], 0xf4),
        (OWNER, InterestRate, &[("ETH", "0")], 0x68),
        (OTHER, Multiplier, &[("xyz:MISSING", "x")], 0x68),
        // The permission comes before the texts.
        (OTHER, Multiplier, &[("xyz:ONE", "x")], 0xf4),
        (OWNER, Multiplier, &[("xyz:ONE", "x")], 0xb0),
        (OWNER, Multiplier, &[("xyz:ONE", "")], 0xb0),
        (OWNER, Multiplier, &[("xyz:ONE", "10.0000001")], 0xf0),
        (OWNER, Multiplier, &[("xyz:ONE", "-0.01")], 0xf0),
        (OWNER, InterestRate, &[("xyz:ONE", "-0.0100000001")], 0xf0),
        (OWNER, Clamp, &[("xyz:ONE", "0.011")], 0xf0),
        // The entry of xyz:ONE passes first, and is still not written.
        (OWNER, Clamp, &[("xyz:TWO", "1"), ("xyz:ONE", "0.01")], 0xf0),
        (
            OWNER,
            Clamp,
            &[("xyz:TWO", LONG_ZERO), ("xyz:ONE", "0.01")],
            0x158,
        ),
    ];
    for (index, (caller, setting, entries, tag)) in refused.into_iter().enumerate() {
        apply(
            &mut node,
            caller,
            START + 3 + index as u64,
            set(setting, entries),
            Rejected(tag),
        );
        assert_eq!(rows(&node), before, "row {index}");
    }
    let mut now = START + 20;
    let mut send = |node: &mut NodeEngine, setting, entries: &[(&'static str, &'static str)]| {
        now += 1;
        apply(node, OWNER, now, set(setting, entries), Applied);
    };
    send(&mut node, Multiplier, &[("xyz:TWO", "10")]);
    send(
        &mut node,
        Multiplier,
        &[("xyz:ONE", "0"), ("xyz:TWO", "1.5")],
    );
    send(&mut node, InterestRate, &[("xyz:ONE", "-0.01")]);
    send(&mut node, Clamp, &[("xyz:TWO", "1e-3")]);
    let mut node = home.reopen(node);
    // The native maps keep the order of the first insertion.
    assert_eq!(
        values(&node, "xyz", Multiplier),
        [(10_001, 1.5), (10_000, 0.0)]
    );
    assert_eq!(values(&node, "xyz", InterestRate), [(10_000, -0.01)]);
    assert_eq!(values(&node, "xyz", Clamp), [(10_001, 0.001)]);
    assert!(
        FundingSetting::ALL
            .iter()
            .all(|&s| values(&node, "abc", s).is_empty())
    );

    // A checkpoint cannot carry a value that no action can set.
    let ledger = node.ledgers.encode();
    for (asset, value, known) in [
        (10_002, 0.0, false),
        (20_000, 0.0, false),
        (10_000, -1.0, false),
        (10_000, 0.0, true),
    ] {
        let deployment = node.ledgers.deployment.as_mut().unwrap();
        let row = deployment.funding_for_test("xyz");
        let kept = std::mem::take(row);
        row.insert(Clamp, asset, value);
        let mut bytes = node.ledgers.encode();
        if known {
            // Repeat the only entry: the row lengths 0, 0, 1 become 0, 0, 2.
            let entry = [251, 0x10, 0x27, 0];
            let row = [&[0, 0, 1], &entry[..]].concat();
            let found: Vec<_> = (0..bytes.len())
                .filter(|&at| bytes[at..].starts_with(&row))
                .collect();
            let [at] = found[..] else { panic!("{found:?}") };
            bytes[at + 2] = 2;
            bytes.splice(at + 3..at + 3, entry);
        }
        let error = Ledgers::decode(CHAIN, &bytes).err();
        assert_eq!(
            error.as_deref(),
            Some("invalid HIP-3 funding value"),
            "{asset} {value}"
        );
        *node
            .ledgers
            .deployment
            .as_mut()
            .unwrap()
            .funding_for_test("xyz") = kept;
    }
    assert_eq!(node.ledgers.encode(), ledger);
    assert!(Ledgers::decode(CHAIN, &ledger).is_ok());

    // A disabled DEX refuses the values, also from its deployer.
    for (step, coin) in ["xyz:ONE", "xyz:TWO"].into_iter().enumerate() {
        apply(
            &mut node,
            OWNER,
            START + 300_000 * (step as u64 + 1),
            halt(coin, true),
            Applied,
        );
    }
    apply(&mut node, OWNER, START + 600_001, disable("xyz"), Applied);
    let late = set(Clamp, &[("xyz:ONE", "0")]);
    apply(&mut node, OWNER, START + 600_002, late, Rejected(0x178));
}

#[test]
fn signed_deployer_fees_wait_a_minute_and_survive_restart() {
    use action_wire::user::nested::perp::DeployerFee;
    use dex_registry::metadata_reader::GrowthMode::{self, Disabled, Enabled};
    use dex_registry::registry::deployer_fees::deployer_fees;
    let set = |entries: &[(&'static str, &'static str, bool)]| {
        let fee = |&(coin, scale, growth_mode)| (coin, DeployerFee { scale, growth_mode });
        wire(PerpDeploy::SetDeployerFees(
            entries.iter().map(fee).collect(),
        ))
    };
    let fees = |node: &NodeEngine, dex: &str| -> Vec<(u64, f64, GrowthMode)> {
        let row = node.deployment().unwrap().dex(dex).unwrap();
        let states = deployer_fees(&row.metadata).unwrap();
        states.iter().map(|(k, s)| (*k, s.fs, s.gm)).collect()
    };
    let home = Home::new("deployer-fees");
    let mut node = home.engine();
    for (user, at, bytes) in [
        (OWNER, 0, register("xyz", "xyz:ONE", true)),
        (OWNER, 1, append("xyz:TWO", "8", None)),
        (OTHER, 2, register("abc", "abc:NEW", true)),
    ] {
        apply(&mut node, user, START + at, bytes, Applied);
    }
    node.ledgers
        .perps
        .markets
        .push(crate::perp_ledger::PerpMarket {
            name: "BTC".into(),
            sz_decimals: 2,
            margin_table: 1,
            oracle_px: 10,
            mark_px: 10,
        });
    let before = rows(&node);
    let refused: [(Address, &[(&str, &str, bool)], u16); 13] = [
        (OWNER, &[], 0xf8),
        (OWNER, &[("xyz:ONE", "2", false), ("abc:NEW", "2", false)], 0xf8),
        (OWNER, &[("zzz:ONE", "2", false)], 0x156),
        (OWNER, &[("BTC", "2", false)], 0xf4),
        (OWNER, &[("ETH", "2", false)], 0x68),
        (OTHER, &[("xyz:MISSING", "x", false)], 0x68),
        // The permission comes before the scale.
        (OTHER, &[("xyz:ONE", "x", false)], 0xf4),
        (OWNER, &[("xyz:ONE", "x", false)], 0xb0),
        (OWNER, &[("xyz:ONE", LONG_ZERO, false)], 0x158),
        (OWNER, &[("xyz:ONE", "3.0000000001", false)], 0xf5),
        (OWNER, &[("xyz:ONE", "10", true)], 0xf6),
        (OWNER, &[("xyz:ONE", "-1", true)], 0xf6),
        // The entry of xyz:ONE passes first, and is still not written.
        (OWNER, &[("xyz:TWO", "4", false), ("xyz:ONE", "2", false)], 0xf5),
    ];
    for (index, (caller, entries, tag)) in refused.into_iter().enumerate() {
        let at = START + 3 + index as u64;
        apply(&mut node, caller, at, set(entries), Rejected(tag));
        assert_eq!(rows(&node), before, "row {index}");
    }
    let first = START + 20;
    let both = set(&[("xyz:ONE", "1", false), ("xyz:TWO", "9.5", true)]);
    apply(&mut node, OWNER, first, both, Applied);
    // Scale 1 without growth mode is the default, which has no entry.
    assert_eq!(fees(&node, "xyz"), [(10_001, 9.5, Enabled)]);
    let mut node = home.reopen(node);
    assert_eq!(fees(&node, "xyz"), [(10_001, 9.5, Enabled)]);
    assert!(fees(&node, "abc").is_empty());

    // The other asset is free. The changed one waits for 60 seconds, also
    // after the restart, unless nothing changes.
    let one = set(&[("xyz:ONE", "2", false), ("xyz:TWO", "9.5", true)]);
    apply(&mut node, OWNER, first + 1, one, Applied);
    let kept = rows(&node);
    let next = || set(&[("xyz:TWO", "3", false)]);
    apply(&mut node, OWNER, first + 59_999, next(), Rejected(0xf0));
    assert_eq!(rows(&node), kept);
    apply(&mut node, OWNER, first + 60_000, next(), Applied);
    assert_eq!(
        fees(&node, "xyz"),
        [(10_001, 3.0, Disabled), (10_000, 2.0, Disabled)]
    );

    // A checkpoint cannot carry a fee that no action can set.
    let ledger = node.ledgers.encode();
    let needle = [&[0xa2, b'f', b's', 0xcb][..], &3f64.to_be_bytes()].concat();
    let at = (0..ledger.len())
        .find(|&at| ledger[at..].starts_with(&needle))
        .unwrap();
    for scale in [3.5, -1.0, f64::NAN, f64::INFINITY] {
        let mut bytes = ledger.clone();
        bytes[at + 4..at + 12].copy_from_slice(&f64::to_be_bytes(scale));
        assert_eq!(
            Ledgers::decode(CHAIN, &bytes).err().as_deref(),
            Some("invalid HIP-3 deployer fee"),
            "{scale}"
        );
    }
    // The asset 10,001 as 10,002, which the DEX does not have.
    let key = at - 6;
    assert_eq!(ledger[key - 1..key + 2], [0x27, 0x11, 0x82]);
    let mut bytes = ledger.clone();
    bytes[key] = 0x12;
    assert_eq!(
        Ledgers::decode(CHAIN, &bytes).err().as_deref(),
        Some("invalid HIP-3 deployer fee")
    );
    assert!(Ledgers::decode(CHAIN, &ledger).is_ok());
}

/// 101 bytes.
const LONG_ZERO: &str = concat!(
    "0.000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000"
);

fn insert_table(dex: &str, description: &str, tiers: &[(u64, u8)]) -> Vec<u8> {
    use action_wire::user::nested::perp::{InsertMarginTable, MarginTable, MarginTier};
    let tier = |&(lower_bound, max_leverage)| MarginTier {
        lower_bound,
        max_leverage,
    };
    wire(PerpDeploy::InsertMarginTable(InsertMarginTable {
        dex,
        margin_table: MarginTable {
            description,
            margin_tiers: tiers.iter().map(tier).collect(),
        },
    }))
}

#[test]
fn signed_margin_tables_can_be_used_by_the_assets_and_survive_restart() {
    // ID, name, last word, and per tier the lower bound, leverage and deduction.
    type Row = (u32, String, u64, Vec<(u64, u8, u64)>);
    let tables = |node: &NodeEngine, dex: &str| -> Vec<Row> {
        use clearinghouse::margin_tiers::TierStorage::Flat;
        let row = node.deployment().unwrap().dex(dex).unwrap();
        let tables = &row.clearinghouse.house.metadata.tables;
        let table = |(id, table): (u32, &crate::perp_deploy::margin_tables::Table)| {
            let Flat(tiers) = &table.0.tiers else {
                panic!("a tier tree")
            };
            let tiers = tiers.iter().map(|(k, t)| (*k, t.leverage.get(), t.deduction));
            (id, table.0.name.clone(), table.0.metadata, tiers.collect())
        };
        let rows = crate::perp_deploy::margin_tables::rows(tables).into_iter();
        rows.map(table).collect()
    };
    let home = Home::new("margin-tables");
    let mut node = home.engine();
    for (user, at, bytes) in [
        (OWNER, 0, register("xyz", "xyz:ONE", true)),
        (OWNER, 1, append("xyz:TWO", "8", None)),
        (OTHER, 2, register("abc", "abc:NEW", true)),
    ] {
        apply(&mut node, user, START + at, bytes, Applied);
    }
    let word = node.deployment().unwrap().dex("xyz").unwrap().clearinghouse.collateral;
    let seed: Row = (50, String::new(), word, vec![(0, 50, 0)]);
    assert_eq!(tables(&node, "xyz"), [seed.clone()]);
    let before = rows(&node);
    let long = "d".repeat(251);
    let refused: [(Address, &str, &str, &[(u64, u8)], u16); 12] = [
        (OWNER, "zzz", "t", &[(0, 7)], 0x156),
        (OWNER, "", "t", &[(0, 7)], 0xf4),
        // The permission comes before the table.
        (OTHER, "xyz", "t", &[(0, 51)], 0xf4),
        (OWNER, "xyz", &long, &[], 0x16c),
        (OWNER, "xyz", "t", &[], 0x16b),
        (OWNER, "xyz", "t", &[(0, 9), (1, 8), (2, 7), (3, 6)], 0x158),
        (OWNER, "xyz", "t", &[(0, 51)], 0x42),
        (OWNER, "xyz", "t", &[(1, 50)], 0x16b),
        (OWNER, "xyz", "t", &[(0, 9), (5, 9)], 0x16b),
        (OWNER, "xyz", "t", &[(0, 9), (0, 8)], 0x16b),
        (OWNER, "xyz", "t", &[(0, 9), (1_000_000_000_000_001, 8)], 0x16b),
        (OWNER, "xyz", "t", &[(0, 9), (u64::MAX, 8)], 0x154),
    ];
    for (index, (caller, dex, description, tiers, tag)) in refused.into_iter().enumerate() {
        let at = START + 3 + index as u64;
        let bytes = insert_table(dex, description, tiers);
        apply(&mut node, caller, at, bytes, Rejected(tag));
        assert_eq!(rows(&node), before, "row {index}");
    }

    let ids = |id| wire(PerpDeploy::SetMarginTableIds(vec![("xyz:TWO", id)]));
    let at = START + 20;
    apply(&mut node, OWNER, at, ids(51), Rejected(0x16a));
    let tiers = [(0, 20), (500, 10)];
    apply(&mut node, OWNER, at + 1, insert_table("xyz", "two tiers", &tiers), Applied);
    apply(&mut node, OWNER, at + 2, ids(51), Applied);
    let first: Row = (51, "two tiers".into(), word, vec![(0, 20, 0), (500, 10, 13)]);
    assert_eq!(tables(&node, "xyz"), [seed.clone(), first.clone()]);

    // The asset keeps its table, and the next table takes the next ID.
    let mut node = home.reopen(node);
    assert_eq!(tables(&node, "xyz"), [seed, first]);
    let key = |node: &NodeEngine| {
        let row = node.deployment().unwrap().dex("xyz").unwrap();
        row.clearinghouse.house.metadata.assets.records[1].key
    };
    assert_eq!(key(&node), 51);
    apply(&mut node, OWNER, at + 3, insert_table("xyz", "", &[(0, 1)]), Applied);
    assert_eq!(tables(&node, "xyz")[2], (52, String::new(), word, vec![(0, 1, 0)]));
    apply(&mut node, OWNER, at + 4, ids(52), Applied);
    // The tables of another DEX are its own.
    assert_eq!(tables(&node, "abc").len(), 1);

    // A new asset can take a table too.
    let mut third = append("xyz:SIX", "8", None);
    let field = third.windows(13).position(|w| w == b"marginTableId").unwrap() + 13;
    third[field] = 52;
    apply(&mut node, OWNER, at + 5, third, Applied);
    for count in 3..100 {
        let bytes = insert_table("xyz", "more", &[(0, 5)]);
        apply(&mut node, OWNER, at + 10 + count, bytes, Applied);
    }
    let full = insert_table("xyz", "more", &[(0, 5)]);
    apply(&mut node, OWNER, at + 200, full, Rejected(0x17b));
    let all = tables(&node, "xyz");
    assert_eq!((all.len(), all[99].0), (100, 149));
    let node = home.reopen(node);
    assert_eq!(tables(&node, "xyz"), all);
}

#[test]
fn a_checkpoint_with_dexes_of_the_older_form_is_refused_by_name() {
    let home = Home::new("older-form");
    let mut node = home.engine();
    let section = |node: &NodeEngine| {
        let section = rows(node);
        let bytes = node.ledgers.encode();
        let at = bytes.windows(section.len()).position(|w| w == section);
        (bytes, at.unwrap())
    };
    // Without a DEX the section is as the older nodes wrote it.
    let (bytes, at) = section(&node);
    assert_eq!(bytes[at], 1);
    assert!(Ledgers::decode(CHAIN, &bytes).is_ok());

    apply(&mut node, OWNER, START, register("xyz", "xyz:NEW", true), Applied);
    let (mut bytes, at) = section(&node);
    assert_eq!(bytes[at], 3);
    let older = "the checkpoint has 1 HIP-3 DEXes written by an older hl-node";
    for (form, want) in
        [(1, older), (2, older), (4, "unknown form 4 of the HIP-3 deployment section")]
    {
        bytes[at] = form;
        let error = Ledgers::decode(CHAIN, &bytes).err().unwrap();
        assert!(error.contains(want), "{error}");
    }

    // The node refuses to open such a directory and names the reason.
    let path = home.0.clone();
    node.persist_checkpoint().unwrap();
    drop(node);
    let files = |dir: &std::path::Path| -> Vec<PathBuf> {
        let mut found = vec![dir.to_path_buf()];
        let mut at = 0;
        while at < found.len() {
            if let Ok(entries) = std::fs::read_dir(&found[at]) {
                found.extend(entries.map(|entry| entry.unwrap().path()));
            }
            at += 1;
        }
        found.retain(|path| path.file_name().is_some_and(|name| name == "ledgers.bin"));
        found
    };
    let ledgers = files(&path);
    assert!(!ledgers.is_empty());
    for file in &ledgers {
        let mut bytes = std::fs::read(file).unwrap();
        bytes[at] = 1;
        std::fs::write(file, bytes).unwrap();
    }
    let error = NodeEngine::open_or_restore(CHAIN, &path).err().unwrap();
    let error = format!("{error:?} {error}");
    assert!(error.contains("written by an older hl-node"), "{error}");
}

#[test]
fn signed_annotations_are_answered_by_info_and_survive_restart() {
    use action_wire::user::nested::perp::PerpAnnotation;
    let set = |coin: &'static str, category: &str, name: Option<&str>, keywords: Vec<&str>| {
        wire(PerpDeploy::SetPerpAnnotation(PerpAnnotation {
            coin,
            category,
            description: "a market",
            display_name: name,
            keywords,
        }))
    };
    let home = Home::new("annotations");
    let mut node = home.engine();
    node.ledgers.perps.markets.push(crate::perp_ledger::PerpMarket {
        name: "BTC".into(),
        sz_decimals: 2,
        margin_table: 1,
        oracle_px: 10,
        mark_px: 10,
    });
    for (user, at, bytes) in [
        (OWNER, 0, register("xyz", "xyz:ZZ", true)),
        (OWNER, 1, append("xyz:AA", "8", None)),
        (OTHER, 2, register("abc", "abc:NEW", true)),
    ] {
        apply(&mut node, user, START + at, bytes, Applied);
    }
    let before = rows(&node);
    let refused = [
        (OWNER, set("zzz:AA", "c", None, vec![]), 0x156),
        (OWNER, set("xyz:NO", "c", None, vec![]), 0x68),
        (OWNER, set("BTC", "c", None, vec![]), 0xf4),
        // The permission comes before the lengths.
        (OTHER, set("xyz:AA", "0123456789012345", None, vec![]), 0xf4),
        (OWNER, set("xyz:AA", "0123456789012345", None, vec![]), 0x158),
        (OWNER, set("xyz:AA", "c", Some("0123456789"), vec![]), 0x158),
        (OWNER, set("xyz:AA", "c", None, vec!["a", "b", "c"]), 0x158),
        (OWNER, set("xyz:AA", "c", None, vec!["a", "01234567890"]), 0x158),
    ];
    for (index, (caller, bytes, tag)) in refused.into_iter().enumerate() {
        apply(&mut node, caller, START + 3 + index as u64, bytes, Rejected(tag));
        assert_eq!(rows(&node), before, "row {index}");
    }
    let first = START + 20;
    let long = set("xyz:ZZ", "012345678901234", Some("012345678"), vec!["0123456789", "b"]);
    apply(&mut node, OWNER, first, long, Applied);
    apply(&mut node, OWNER, first + 1, set("xyz:AA", "", None, vec![]), Applied);
    apply(&mut node, OTHER, first + 2, set("abc:NEW", "stocks", Some(""), vec![]), Applied);

    let day = 86_400_000;
    let mut node = home.reopen(node);
    let kept = rows(&node);
    let other = || set("xyz:ZZ", "indices", None, vec![]);
    apply(&mut node, OWNER, first + day - 1, other(), Rejected(0xf0));
    assert_eq!(rows(&node), kept);

    let node = info::replies(node, &[
        (
            r#"{"type":"perpAnnotation","coin":"xyz:ZZ"}"#,
            r#"{"category":"012345678901234","description":"a market","displayName":"012345678","keywords":["0123456789","b"]}"#,
        ),
        (r#"{"type":"perpAnnotation","coin":"BTC"}"#, "null"),
        (
            r#"{"type":"perpCategories"}"#,
            r#"[["abc:NEW","stocks"],["xyz:AA",""],["xyz:ZZ","012345678901234"]]"#,
        ),
        (
            r#"{"type":"perpConciseAnnotations"}"#,
            r#"[["abc:NEW",{"category":"stocks","displayName":""}],["xyz:AA",{"category":""}],["xyz:ZZ",{"category":"012345678901234","displayName":"012345678","keywords":["0123456789","b"]}]]"#,
        ),
    ]);
    let mut node = node;
    apply(&mut node, OWNER, first + day, other(), Applied);
    let mut node = info::replies(home.reopen(node), &[(
        r#"{"type":"perpAnnotation","coin":"xyz:ZZ"}"#,
        r#"{"category":"indices","description":"a market"}"#,
    )]);

    // The funding values of the same DEX are in `perpDexs`.
    let funding = |bytes| (OWNER, bytes);
    for (index, (user, bytes)) in [
        funding(wire(PerpDeploy::SetFundingMultipliers(vec![("xyz:ZZ", "2.5"), ("xyz:AA", "0.5")]))),
        funding(wire(PerpDeploy::SetFundingClamps(vec![("xyz:ZZ", "0.01")]))),
    ]
    .into_iter()
    .enumerate()
    {
        apply(&mut node, user, first + day + 1 + index as u64, bytes, Applied);
    }
    let reply = info::reply(node, r#"{"type":"perpDexs"}"#);
    let want = concat!(
        r#""assetToFundingMultiplier":[["xyz:AA","0.5"],["xyz:ZZ","2.5"]],"#,
        r#""assetToFundingInterestRate":[],"assetToFundingClamp":[["xyz:ZZ","0.01"]]"#
    );
    assert!(reply.contains(want), "{reply}");
}

#[test]
fn signed_margin_table_ids_apply_as_a_whole_and_survive_restart() {
    let set =
        |entries: &[(&'static str, u32)]| wire(PerpDeploy::SetMarginTableIds(entries.to_vec()));
    let ids = |node: &NodeEngine| {
        let row = node.deployment().unwrap().dex("xyz").unwrap();
        let records = &row.clearinghouse.house.metadata.assets.records;
        records.iter().map(|r| r.key).collect::<Vec<_>>()
    };
    let home = Home::new("margin-table-ids");
    let mut node = home.engine();
    apply(
        &mut node,
        OWNER,
        START,
        register("xyz", "xyz:ONE", true),
        Applied,
    );
    apply(
        &mut node,
        OWNER,
        START + 1,
        append("xyz:TWO", "8", None),
        Applied,
    );
    apply(
        &mut node,
        OTHER,
        START + 2,
        register("abc", "abc:NEW", true),
        Applied,
    );
    node.ledgers
        .perps
        .markets
        .push(crate::perp_ledger::PerpMarket {
            name: "BTC".into(),
            sz_decimals: 2,
            margin_table: 1,
            oracle_px: 10,
            mark_px: 10,
        });
    let before = rows(&node);
    let first = ids(&node);
    let refused: [(Address, &[(&str, u32)], u16); 10] = [
        (OWNER, &[], 0xf8),
        (OWNER, &[("xyz:ONE", 3), ("abc:NEW", 3)], 0xf8),
        (OWNER, &[("zzz:ONE", 3)], 0x156),
        (OWNER, &[("BTC", 3)], 0xf4),
        (OWNER, &[("ETH", 3)], 0x68),
        (OTHER, &[("xyz:MISSING", 51)], 0x68),
        // The permission comes before the table.
        (OTHER, &[("xyz:ONE", 51)], 0xf4),
        (OWNER, &[("xyz:ONE", 51)], 0x16a),
        (OWNER, &[("xyz:ONE", 3), ("xyz:TWO", u32::MAX)], 0x16a),
        (OWNER, &[("xyz:ONE", 0), ("xyz:TWO", 51)], 0x16a),
    ];
    for (index, (caller, entries, tag)) in refused.into_iter().enumerate() {
        apply(
            &mut node,
            caller,
            START + 3 + index as u64,
            set(entries),
            Rejected(tag),
        );
        assert_eq!(rows(&node), before, "row {index}");
    }
    apply(
        &mut node,
        OWNER,
        START + 20,
        set(&[("xyz:TWO", 49)]),
        Applied,
    );
    assert_eq!(ids(&node), [first[0], 49]);
    let both = set(&[("xyz:ONE", 1), ("xyz:TWO", 50)]);
    apply(&mut node, OWNER, START + 21, both, Applied);
    let mut node = home.reopen(node);
    assert_eq!(ids(&node), [1, 50]);
    apply(
        &mut node,
        OWNER,
        START + 22,
        set(&[("xyz:ONE", 50)]),
        Applied,
    );
    assert_eq!(ids(&node), [50, 50]);

    // The target panics when a table without tiers meets one with tiers, so
    // the block has no result here.
    let bytes = set(&[("xyz:ONE", 0), ("xyz:TWO", 3)]);
    let next = block(&mut node, OWNER, START + 23, &bytes);
    let ledger = node.ledgers.encode();
    let error = node.apply_block(next).unwrap_err();
    assert!(format!("{error:?}").contains("margin table 0"), "{error:?}");
    assert_eq!(node.ledgers.encode(), ledger);
    apply(
        &mut node,
        OWNER,
        START + 24,
        set(&[("xyz:ONE", 3)]),
        Applied,
    );
    assert_eq!(ids(&node), [3, 50]);
}

#[test]
fn caps_on_main_and_a_wire_list_without_a_unique_key() {
    let home = Home::new("caps-main");
    let mut node = home.engine();
    node.ledgers
        .perps
        .markets
        .push(crate::perp_ledger::PerpMarket {
            name: "BTC".into(),
            sz_decimals: 2,
            margin_table: 1,
            oracle_px: 10,
            mark_px: 10,
        });
    apply(
        &mut node,
        OWNER,
        START,
        caps(&[("BTC", Some(1))]),
        Rejected(0xf4),
    );
    let ambiguous = caps(&[("BTC", None), ("BTC", Some(2_000_000))]);
    let blk = block(&mut node, OWNER, START + 1, &ambiguous);
    let before = node.ledgers.encode();
    assert!(matches!(
        node.apply_block(blk),
        Err(EngineError::BlockActions(_))
    ));
    assert_eq!(node.ledgers.encode(), before);
}

#[test]
fn signed_star_resolves_the_main_suffix_and_rebuilds_the_override() {
    let home = Home::new("star");
    let mut node = home.engine();
    let create = |coin| {
        wire(PerpDeploy::RegisterAsset(RegisterAsset {
            max_gas: None,
            asset_request: AssetRequest {
                coin,
                sz_decimals: 2,
                oracle_px: "2",
                margin_table_id: 1,
                only_isolated: true,
            },
            dex: "xyz",
            schema: Some(DexSchema {
                full_name: "Reference market",
                collateral_token: 0,
                oracle_updater: None,
                is_star: true,
            }),
        }))
    };
    for name in ["ONE", "TWO"] {
        node.ledgers
            .perps
            .markets
            .push(crate::perp_ledger::PerpMarket {
                name: name.into(),
                sz_decimals: 2,
                margin_table: 1,
                oracle_px: 20,
                mark_px: 20,
            });
    }
    apply(
        &mut node,
        OWNER,
        START,
        create("xyz:MISSING"),
        Rejected(0x68),
    );
    assert!(node.deployment().unwrap().dex("xyz").is_none());
    apply(&mut node, OWNER, START + 1, create("xyz:TWO"), Applied);
    let mut node = home.reopen(node);
    let before = rows(&node);
    apply(
        &mut node,
        OWNER,
        START + 2,
        append("xyz:UNK", "2", None),
        Rejected(0x68),
    );
    assert_eq!(rows(&node), before);
    apply(
        &mut node,
        OWNER,
        START + 3,
        append("xyz:ONE", "2", None),
        Applied,
    );
    let node = home.reopen(node);
    let row = node.deployment().unwrap().dex("xyz").unwrap();
    let DexMetadata::Hip3 { ss: Some(star), .. } = &row.metadata else {
        panic!("missing Star state")
    };
    assert_eq!(star.as_slice(), &[0x80]);
    assert_eq!(
        row.clearinghouse.house.overrides,
        Some([(10_000, 1), (10_001, 0)].into())
    );
}

#[test]
fn signed_reserve_exhaustion_and_testnet_asset_limit_survive_disk() {
    let home = Home::new("asset-limit");
    let mut node = home.engine();
    node.ledgers
        .spot
        .user_states
        .get_mut(&OWNER)
        .unwrap()
        .entry(0)
        .or_default()
        .total = 100_000;
    apply(
        &mut node,
        OWNER,
        START,
        register("xyz", "xyz:A0", true),
        Applied,
    );
    for index in 1..10 {
        apply(
            &mut node,
            OWNER,
            START + index,
            append(&format!("xyz:A{index}"), "1", Some(0)),
            Applied,
        );
    }
    let mut node = home.reopen(node);
    let before = rows(&node);
    let paid = node.ledgers.spot.token_fees_collected[&0];
    assert_eq!(paid, 7 * 300);
    apply(
        &mut node,
        OWNER,
        START + 10,
        append("xyz:A10", "1", Some(0)),
        Rejected(0xf0),
    );
    assert_eq!(rows(&node), before);
    assert_eq!(node.ledgers.spot.token_fees_collected[&0], paid);
    for index in 10..=100 {
        // Supply each next auction at its opening bucket. Non-reserve
        // registrations close that auction and do not spend a reserve.
        let mut auction = inputs().auction.unwrap();
        auction.context.tag = 0;
        auction.bucket_id += index;
        node.ledgers.deployment.as_mut().unwrap().inputs.auction = Some(auction);
        let expected = if index == 100 {
            Rejected(0xf0)
        } else {
            Applied
        };
        apply(
            &mut node,
            OWNER,
            START + index * 1000,
            append(&format!("xyz:A{index}"), "1", None),
            expected,
        );
    }
    let node = home.reopen(node);
    let row = node.deployment().unwrap().dex("xyz").unwrap();
    let DexMetadata::Hip3 { state, .. } = &row.metadata else {
        unreachable!()
    };
    assert_eq!(state.n_reserve_deployments_used, 7);
    assert_eq!(row.asset_entries.len(), 100);
    assert_eq!(row.asset_entries.last().unwrap().word_110, 10_099);
    assert_eq!(node.ledgers.spot.token_fees_collected[&0], paid + 90 * 1000);
}

#[test]
fn caps_count_is_checked_before_key_lookup() {
    let home = Home::new("caps-count");
    let mut node = home.engine();
    let names: Vec<_> = (0..=10_000).map(|n| format!("COIN{n:05}")).collect();
    let entries: Vec<_> = names.iter().map(|s| (s.as_str(), None)).collect();
    // 0x2c66ff8 cuts off at 10001. Exactly 10000 reaches 0x2c66560
    // and rejects the first missing Main symbol instead.
    apply(&mut node, OWNER, START, caps(&entries), Rejected(0x158));
    apply(
        &mut node,
        OWNER,
        START + 1,
        caps(&entries[..10_000]),
        Rejected(0x68),
    );
}

#[test]
fn checkpoint_rejects_caps_outside_the_row_or_admissible_range() {
    use dex_registry::registry::{OI_CAP_LIMIT, OI_CAP_MIN};
    let home = Home::new("caps-row");
    let mut node = home.engine();
    apply(
        &mut node,
        OWNER,
        START,
        register("xyz", "xyz:TWO", true),
        Applied,
    );
    for (i, (good, bad_asset, bad_cap)) in [
        (OI_CAP_MIN, 20_000, OI_CAP_MIN),
        (OI_CAP_MIN, 10_001, OI_CAP_MIN),
        (OI_CAP_MIN, 10_000, OI_CAP_MIN - 1),
        (OI_CAP_LIMIT - 1, 10_000, OI_CAP_LIMIT),
    ]
    .into_iter()
    .enumerate()
    {
        apply(
            &mut node,
            OWNER,
            START + 1 + i as u64,
            caps(&[("xyz:TWO", Some(good))]),
            Applied,
        );
        let mut ledger = node.ledgers.encode();
        let before = metadata(&node, "xyz");
        let mut invalid = dex_registry::reload::decode_exact(&before).unwrap();
        let DexMetadata::Hip3 { schema, .. } = &mut invalid else {
            unreachable!()
        };
        schema.asset_to_oi_cap = [(bad_asset, bad_cap)].into();
        let mut bytes = Vec::new();
        invalid.encode_msgpack(WireMode::Map, &mut bytes);
        assert_eq!(before.len(), bytes.len());
        let index = ledger
            .windows(before.len())
            .position(|w| w == before)
            .unwrap();
        ledger[index..index + bytes.len()].copy_from_slice(&bytes);
        assert_eq!(
            Ledgers::decode(CHAIN, &ledger).err().as_deref(),
            Some("invalid HIP-3 open interest cap")
        );
        assert_eq!(metadata(&node, "xyz"), before);
    }
}

#[cfg(test)]
mod quote_token_cancels;
mod token_records;
mod token_actions;

/// `l` takes the markets of the main DEX only. #115 tells a market of a created DEX (`0x65`) from
/// one that is not there (`0x64`): RE-010-i3919-cap-markets-vote.
#[test]
fn a_market_of_a_created_dex_cannot_be_voted_to_its_cap() {
    use action_wire::user::nested::global::GlobalVote;
    let home = Home::new("cap-vote");
    let mut node = home.engine();
    apply(&mut node, OWNER, START, register("xyz", "xyz:NEW", true), Applied);
    for (offset, (asset, expected)) in (1..).zip([
        (110_000, Rejected(0x65)),
        (110_001, Rejected(0x64)),
        (120_000, Rejected(0x64)),
        (0, Rejected(0x64)),
    ]) {
        let vote = GlobalVote::l(vec![asset]).encode(ContainerMode::Map).unwrap();
        // The key votes itself, not the account that it is an agent of.
        let key = signed(START + offset, &vote).1;
        let store = node.ledgers.l1_validators.store.as_mut().unwrap();
        let snapshot = store.history.get_mut(&store.selected_epoch).unwrap();
        // One validator with all of the stake.
        while snapshot.members.len() > 1 {
            snapshot.members.pop_last();
        }
        snapshot.members.first_entry().unwrap().get_mut().signer = key;
        let block = block(&mut node, OWNER, START + offset, &vote);
        node.apply_block(block).unwrap();
        assert_eq!(node.last_action_results(), &[expected], "{asset}");
    }
}
