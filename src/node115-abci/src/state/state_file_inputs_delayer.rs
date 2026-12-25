//! Root-input projection for Exchange slot 41 (`action_delayer`, `#115` `0x40c0..0x4138`).
//!
//! Covers all 6 top-level `ActionDelayer` fields, all `DelayedAction` envelope
//! fields, and all 92 recovered `Action` variants (`0..=91`), matching the
//! `#115` compact Exchange visitor (`action_delayer.rs`) byte-for-byte.

use std::collections::BTreeMap;

use super::{
    named_checkpoint_typed::timers::{
        ActionDelayer, Broadcaster, DelayedAction,
        action::{
            Abstraction, Action, AddressEncoding, Category, Choice, Deposit, EthEventKind,
            FinalizeInput, GlobalVote, Grouping, LiquidateRequest, Modify, Operation, Order,
            OrderBuilderInfo, OrderId, OrderType, OutcomeDeploy, OutcomeDeployer, PerpDeploy,
            ProfileIp, Retracement, Role, Signature, SignerOperation, SpotDeploy, Tif, Tpsl,
            TwapDetails, UserOutcome, ValidatorOperation, ValidatorSet, ValidatorVote,
        },
    },
    state_file_inputs::{Sink, path_at},
    state_file_inputs_vtg::global_action_to_vtg_p,
};
use crate::abci_hash::{
    Blake3Hasher, ReductionNode as Node, ReductionRow, blake3_hash,
    signature_tracker::PackedDateTime,
    validator_vote_key::VoteKey,
    vtg_tracker::{PField, PFieldKind, VoteProjection, reduce_field_lists, reduce_p_values},
};
use node115_checkpoint_clock_text::time_producer::DateTime;

const MAX_ACTION_INDIRECTIONS: usize = 32;

fn u256_le(be: [u8; 32]) -> [u8; 32] {
    let mut le = be;
    le.reverse();
    le
}

fn word_leaf(v: u64) -> Node {
    Node::Leaf(blake3_hash(&v.to_le_bytes()))
}

fn opt_group(children: impl IntoIterator<Item = Option<Node>>) -> Node {
    Node::Nested(
        children
            .into_iter()
            .enumerate()
            .filter_map(|(i, value)| {
                value.map(|value| ReductionRow {
                    index: i as u64,
                    value,
                })
            })
            .collect(),
    )
}

struct ColStream(Option<Blake3Hasher>);

impl ColStream {
    fn new() -> Self {
        Self(None)
    }

    fn append(&mut self, bytes: &[u8]) {
        self.0.get_or_insert_with(Blake3Hasher::new).update(bytes);
    }

    fn word(&mut self, value: u64) {
        self.append(&value.to_le_bytes());
    }

    fn time(&mut self, t: DateTime) {
        let bytes = PackedDateTime {
            date: t.date.packed,
            secs: t.seconds_of_day,
            frac: t.nanoseconds,
        }
        .leaf_bytes();
        self.append(&bytes);
    }

    fn finish(self) -> Option<Node> {
        self.0.map(|h| Node::Leaf(h.finalize()))
    }
}

fn p_u8(b: u8) -> PField {
    PField::Value(vec![b])
}

fn p_bool(b: bool) -> PField {
    p_u8(u8::from(b))
}

fn p_u32(v: u32) -> PField {
    PField::Value(v.to_le_bytes().to_vec())
}

fn p_u64(v: u64) -> PField {
    PField::Value(v.to_le_bytes().to_vec())
}

fn p_bytes(b: &[u8]) -> PField {
    PField::Value(b.to_vec())
}

fn p_str(s: &str) -> PField {
    p_bytes(s.as_bytes())
}

fn p_opt_str(s: &Option<String>) -> PField {
    PField::Optional(s.as_ref().map(|x| x.as_bytes().to_vec()))
}

fn p_opt_u64(v: Option<u64>) -> PField {
    PField::Optional(v.map(|x| x.to_le_bytes().to_vec()))
}

fn p_opt_bool(v: Option<bool>) -> PField {
    PField::Optional(v.map(|b| vec![u8::from(b)]))
}

fn p_opt_addr(a: Option<[u8; 20]>) -> PField {
    PField::Optional(a.map(|x| x.to_vec()))
}

fn p_map_str_str(m: &BTreeMap<String, String>) -> PField {
    PField::Map(m.iter().map(|(k, v)| (p_str(k), p_str(v))).collect())
}

fn op_disc(op: Operation) -> u8 {
    match op {
        Operation::Borrow => 0,
        Operation::Supply => 1,
        Operation::Repay => 2,
        Operation::Withdraw => 3,
    }
}

fn abs_disc(a: Abstraction) -> u8 {
    match a {
        Abstraction::E => 0,
        Abstraction::I => 1,
        Abstraction::Z => 2,
        Abstraction::UnifiedAccount => 3,
        Abstraction::PortfolioMargin => 4,
    }
}

fn cat_disc(c: Category) -> u8 {
    match c {
        Category::Accelerated => 0,
        Category::Constitutional => 1,
        Category::Ecosystem => 2,
        Category::Electoral => 3,
    }
}

fn choice_disc(c: Choice) -> u8 {
    match c {
        Choice::Yes => 0,
        Choice::No => 1,
        Choice::Abstain => 2,
    }
}

fn eth_event_disc(e: EthEventKind) -> u64 {
    match e {
        EthEventKind::Deposit => 0,
        EthEventKind::InvalidatedWithdrawal => 1,
        EthEventKind::RequestedWithdrawal => 2,
        EthEventKind::FinalizedWithdrawal => 3,
        EthEventKind::FinalizedValidatorSetUpdate => 4,
        EthEventKind::RequestedValidatorSetUpdateEvent => 5,
    }
}

fn tif_disc(t: Tif) -> u64 {
    match t {
        Tif::Alo => 0,
        Tif::Ioc => 1,
        Tif::Gtc => 2,
        Tif::FrontendMarket => 3,
        Tif::LiquidationMarket => 4,
    }
}

fn tpsl_disc(t: Tpsl) -> u64 {
    match t {
        Tpsl::Tp => 0,
        Tpsl::Sl => 1,
    }
}

fn emit_sig(sink: &mut Sink, base: &[u64], s: &Signature) {
    sink.put(&path_at(base, 0), &u256_le(s.r.0));
    sink.put(&path_at(base, 1), &u256_le(s.s.0));
    sink.put(&path_at(base, 2), &[s.v.0]);
}

fn emit_validator_set(sink: &mut Sink, base: &[u64], vs: &ValidatorSet) {
    let set = path_at(base, 0);
    let vals = path_at(&set, 0);
    for p in &vs.profiles {
        sink.word(&path_at(&vals, 0), p.power);
        sink.put(&path_at(&vals, 1), &p.validator.0);
        sink.put(&path_at(&vals, 2), &p.signer.0);
    }
    sink.word(&path_at(&set, 1), vs.profiles.len() as u64);
    sink.word(&path_at(base, 1), vs.epoch);
}

fn emit_deposit(sink: &mut Sink, base: &[u64], d: &Deposit) {
    sink.put(&path_at(base, 0), &d.user.0);
    sink.word(&path_at(base, 1), d.usd);
    let e = path_at(base, 2);
    sink.word(&path_at(&e, 0), d.eth_id.block);
    sink.word(&path_at(&e, 1), d.eth_id.transaction);
    sink.byte_enum(&path_at(&e, 2), eth_event_disc(d.eth_id.event));
    sink.word(&path_at(&e, 3), d.eth_id.index);
    sink.put(&path_at(&e, 4), &d.eth_id.hash.0);
}

fn emit_order_id(sink: &mut Sink, base: &[u64], id: &OrderId) {
    match id {
        OrderId::Oid(n) => {
            sink.word(&path_at(base, 0), *n);
            sink.word(&path_at(base, 2), 0);
        }
        OrderId::Cloid(c) => {
            sink.put(&path_at(base, 1), &c.0);
            sink.word(&path_at(base, 2), 1);
        }
    }
}

fn emit_order(sink: &mut Sink, base: &[u64], o: &Order) {
    sink.put(&path_at(base, 0), &o.asset.0.to_le_bytes());
    sink.flag(&path_at(base, 1), o.is_buy);
    sink.word(&path_at(base, 2), o.limit_px.0);
    sink.word(&path_at(base, 3), o.size.0);
    sink.flag(&path_at(base, 4), o.reduce_only);
    let kind = path_at(base, 5);
    match &o.kind {
        OrderType::Limit(l) => {
            sink.byte_enum(&path_at(&kind, 0), tif_disc(l.tif));
            sink.word(&path_at(&kind, 2), 0);
        }
        OrderType::Trigger(t) => {
            let p1 = path_at(&kind, 1);
            sink.flag(&path_at(&p1, 0), t.is_market);
            sink.word(&path_at(&p1, 1), t.trigger_px.0);
            sink.byte_enum(&path_at(&p1, 2), tpsl_disc(t.tpsl));
            sink.word(&path_at(&kind, 2), 1);
        }
    }
    sink.tagged(&path_at(base, 6), o.cloid.is_some(), |s, q| {
        s.put(q, &o.cloid.unwrap().0);
    });
}

fn emit_modify(sink: &mut Sink, base: &[u64], m: &Modify) {
    emit_order_id(sink, &path_at(base, 0), &m.oid);
    emit_order(sink, &path_at(base, 1), &m.order);
}

fn emit_order_builder(sink: &mut Sink, base: &[u64], b: &Option<OrderBuilderInfo>) {
    sink.tagged(base, b.is_some(), |s, q| {
        let info = b.as_ref().unwrap();
        s.put(&path_at(q, 0), &info.b.0);
        s.word(&path_at(q, 1), info.f);
        let list = path_at(q, 2);
        let items = path_at(&list, 0);
        for sub in &info.s {
            s.put(&path_at(&items, 0), &sub.b.0);
            s.word(&path_at(&items, 1), sub.s);
        }
        s.word(&path_at(&list, 1), info.s.len() as u64);
    });
}

fn single_pfield(kind: PFieldKind, rows: impl Iterator<Item = PField>) -> Option<Node> {
    let Node::Nested(mut fields) = reduce_field_lists([kind], rows.map(|v| [Some(v)]))? else {
        return None;
    };
    Some(fields.pop()?.value)
}

fn action_index(a: &Action) -> u64 {
    match a {
        Action::Noop {} => 0,
        Action::ApproveAgent { .. } => 1,
        Action::BatchModify { .. } => 2,
        Action::Cancel { .. } => 3,
        Action::CancelByCloid { .. } => 4,
        Action::ClaimRewards {} => 5,
        Action::CreateSubAccount { .. } => 6,
        Action::CreateVault { .. } => 7,
        Action::EvmRawTx { .. } => 8,
        Action::ForceIncreaseEpoch { .. } => 9,
        Action::Liquidate { .. } => 10,
        Action::LinkStakingUser { .. } => 11,
        Action::Modify { .. } => 12,
        Action::NetChildVaultPositions { .. } => 13,
        Action::Order { .. } => 14,
        Action::RegisterReferrer { .. } => 15,
        Action::RegisterValidator { .. } => 16,
        Action::CValidator(_) => 17,
        Action::ScheduleCancel { .. } => 18,
        Action::SetDisplayName { .. } => 19,
        Action::VoteGlobal(_) => 20,
        Action::ValidatorL1Vote(_) => 21,
        Action::ValidatorL1Stream { .. } => 22,
        Action::ValidatorL1Status { .. } => 23,
        Action::ValidatorL1UpdateReferenceOracle { .. } => 24,
        Action::SetGlobal { .. } => 25,
        Action::SetReferrer { .. } => 26,
        Action::SpotDeploy(_) => 27,
        Action::SpotUser { .. } => 28,
        Action::SpotSend { .. } => 29,
        Action::SignValidatorSetUpdate { .. } => 30,
        Action::SubAccountModify { .. } => 31,
        Action::SubAccountTransfer { .. } => 32,
        Action::SubAccountSpotTransfer { .. } => 33,
        Action::TokenDelegate { .. } => 34,
        Action::TwapCancel { .. } => 35,
        Action::TwapOrder { .. } => 36,
        Action::UpdateIsolatedMargin { .. } => 37,
        Action::TopUpIsolatedOnlyMargin { .. } => 38,
        Action::UpdateLeverage { .. } => 39,
        Action::UsdSend { .. } => 40,
        Action::ValidatorSignWithdrawal { .. } => 41,
        Action::VaultDistribute { .. } => 42,
        Action::VaultModify { .. } => 43,
        Action::VaultTransfer { .. } => 44,
        Action::VoteEthDeposit { .. } => 45,
        Action::VoteEthFinalizedValidatorSetUpdate { .. } => 46,
        Action::VoteEthFinalizedWithdrawal { .. } => 47,
        Action::Withdraw3 { .. } => 48,
        Action::GovPropose { .. } => 49,
        Action::GovVote { .. } => 50,
        Action::UsdClassTransfer { .. } => 51,
        Action::MultiSig { .. } => 52,
        Action::ConvertToMultiSigUser { .. } => 53,
        Action::ApproveBuilderFee { .. } => 54,
        Action::StartFeeTrial { .. } => 55,
        Action::SystemBole { .. } => 56,
        Action::SystemSpotSend { .. } => 57,
        Action::DeployerSendToEvmForFrozenUser { .. } => 58,
        Action::SystemUsdClassTransfer { .. } => 59,
        Action::CSigner(_) => 60,
        Action::CWithdraw { .. } => 61,
        Action::CDeposit { .. } => 62,
        Action::CUserModify { .. } => 63,
        Action::ReassessFees {} => 64,
        Action::EvmUserModify { .. } => 65,
        Action::ReserveRequestWeight { .. } => 66,
        Action::FinalizeEvmContract { .. } => 67,
        Action::PerpDeploy(_) => 68,
        Action::SendAsset { .. } => 69,
        Action::SystemApproveBuilderFee { .. } => 70,
        Action::SystemSendAsset { .. } => 71,
        Action::AgentEnableDexAbstraction {} => 72,
        Action::UserDexAbstraction { .. } => 73,
        Action::BorrowLend { .. } => 74,
        Action::SendToEvmWithData { .. } => 75,
        Action::UserPortfolioMargin { .. } => 76,
        Action::UserSetAbstraction { .. } => 77,
        Action::AgentSetAbstraction { .. } => 78,
        Action::UserOutcome(_) => 79,
        Action::GossipPriorityBid { .. } => 80,
        Action::AgentSendAsset { .. } => 81,
        Action::Hip3LiquidatorTransfer { .. } => 82,
        Action::L1ValidatorVoteBridgeDeposit { .. } => 83,
        Action::AuthorizeAqav2Role { .. } => 84,
        Action::StakingLinkDisableTradingUser { .. } => 85,
        Action::VoteL1Hash { .. } => 86,
        Action::VoteAbciDigest { .. } => 87,
        Action::ActivateOutcomeDeployer(_) => 88,
        Action::TrailingStop { .. } => 89,
        Action::OutcomeDeploy { .. } => 90,
        Action::CDeposit2 { .. } => 91,
    }
}

fn project_variant(index: u64, rows: &[&Action], depth: usize) -> Option<Node> {
    use PFieldKind::*;
    let mut sink = Sink::default();
    match index {
        0 | 5 | 64 | 72 => return Some(Node::Nested(vec![])),
        1 => {
            return reduce_field_lists(
                [Raw32, U8, Address, OptionBytes, Raw8],
                rows.iter().map(|a| {
                    let Action::ApproveAgent {
                        signature_chain_id,
                        hyperliquid_chain,
                        agent_address,
                        agent_name,
                        nonce,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_bytes(&u256_le(signature_chain_id.0))),
                        Some(p_u8(hyperliquid_chain.0 as u8)),
                        Some(p_bytes(&agent_address.0)),
                        Some(p_opt_str(agent_name)),
                        Some(p_u64(*nonce)),
                    ]
                }),
            );
        }
        2 => {
            for a in rows {
                let Action::BatchModify { modifies, a: flag } = a else {
                    unreachable!()
                };
                for m in modifies {
                    emit_modify(&mut sink, &[0, 0], m);
                }
                sink.word(&[0, 1], modifies.len() as u64);
                sink.flag(&[1], *flag);
            }
        }
        3 => {
            for a in rows {
                let Action::Cancel { cancels, f } = a else {
                    unreachable!()
                };
                for c in cancels {
                    sink.put(&[0, 0, 0], &c.asset.0.to_le_bytes());
                    sink.word(&[0, 0, 1], c.oid);
                }
                sink.word(&[0, 1], cancels.len() as u64);
                sink.flag(&[1], *f);
            }
        }
        4 => {
            for a in rows {
                let Action::CancelByCloid { cancels, f } = a else {
                    unreachable!()
                };
                for c in cancels {
                    sink.put(&[0, 0, 0], &c.asset.0.to_le_bytes());
                    sink.put(&[0, 0, 1], &c.cloid.0);
                }
                sink.word(&[0, 1], cancels.len() as u64);
                sink.flag(&[1], *f);
            }
        }
        6 | 8 | 15 | 19 | 22 | 26 => {
            return reduce_field_lists(
                [Bytes],
                rows.iter().map(|a| {
                    let raw: &[u8] = match a {
                        Action::CreateSubAccount { name } => name.as_bytes(),
                        Action::EvmRawTx { data } => &data.0,
                        Action::RegisterReferrer { code } => code.as_bytes(),
                        Action::SetDisplayName { display_name } => display_name.as_bytes(),
                        Action::ValidatorL1Stream { risk_free_rate } => risk_free_rate.as_bytes(),
                        Action::SetReferrer { code } => code.as_bytes(),
                        _ => unreachable!(),
                    };
                    [Some(p_bytes(raw))]
                }),
            );
        }
        7 => {
            return reduce_field_lists(
                [Bytes, Bytes, U64, Raw8, OptionU64],
                rows.iter().map(|a| {
                    let Action::CreateVault {
                        name,
                        description,
                        initial_usd,
                        nonce,
                        max_usdc_fee,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_str(name)),
                        Some(p_str(description)),
                        Some(p_u64(*initial_usd)),
                        Some(p_u64(*nonce)),
                        Some(p_opt_u64(*max_usdc_fee)),
                    ]
                }),
            );
        }
        9 => {
            for a in rows {
                let Action::ForceIncreaseEpoch {
                    validators_and_signatures,
                    new_active_epoch,
                    nonce,
                } = a
                else {
                    unreachable!()
                };
                for (h, sig) in validators_and_signatures {
                    sink.put(&[0, 0], &h.0);
                    emit_sig(&mut sink, &[0, 1], sig);
                }
                sink.word(&[0, 2], validators_and_signatures.len() as u64);
                sink.word(&[1], *new_active_epoch);
                sink.word(&[2], *nonce);
            }
        }
        10 => {
            for a in rows {
                let Action::Liquidate {
                    user,
                    default_liquidator,
                    request,
                } = a
                else {
                    unreachable!()
                };
                sink.put(&[0], &user.0);
                sink.put(&[1], &default_liquidator.0);
                match request {
                    LiquidateRequest::Cross(c) => {
                        sink.tagged(&[2, 0], c.liquidator_to_assets.is_some(), |s, q| {
                            let map = c.liquidator_to_assets.as_ref().unwrap();
                            for (u, set) in map {
                                s.put(&path_at(q, 0), &u.0);
                                let sp = path_at(q, 1);
                                for asset in set {
                                    s.put(&path_at(&sp, 0), &asset.0.to_le_bytes());
                                }
                                s.word(&path_at(&sp, 1), set.len() as u64);
                            }
                            s.word(&path_at(q, 2), map.len() as u64);
                        });
                        sink.word(&[2, 2], 0);
                    }
                    LiquidateRequest::Isolated(iso) => {
                        sink.put(&[2, 1], &iso.asset.0.to_le_bytes());
                        sink.word(&[2, 2], 1);
                    }
                }
            }
        }
        11 | 73 | 76 => {
            for a in rows {
                let (cid, chain, user, flag, nonce) = match a {
                    Action::LinkStakingUser {
                        signature_chain_id,
                        hyperliquid_chain,
                        user,
                        is_finalize,
                        nonce,
                    } => (signature_chain_id, hyperliquid_chain, user, *is_finalize, *nonce),
                    Action::UserDexAbstraction {
                        signature_chain_id,
                        hyperliquid_chain,
                        user,
                        enabled,
                        nonce,
                    } => (signature_chain_id, hyperliquid_chain, user, *enabled, *nonce),
                    Action::UserPortfolioMargin {
                        signature_chain_id,
                        hyperliquid_chain,
                        user,
                        enabled,
                        nonce,
                    } => (signature_chain_id, hyperliquid_chain, user, *enabled, *nonce),
                    _ => unreachable!(),
                };
                sink.put(&[0], &u256_le(cid.0));
                sink.put(&[1], &[chain.0 as u8]);
                sink.put(&[2], &user.0);
                sink.flag(&[3], flag);
                sink.word(&[4], nonce);
            }
        }
        12 => {
            for a in rows {
                let Action::Modify { oid, order, a: flag } = a else {
                    unreachable!()
                };
                emit_order_id(&mut sink, &[0], oid);
                emit_order(&mut sink, &[1], order);
                sink.flag(&[2], *flag);
            }
        }
        13 => {
            for a in rows {
                let Action::NetChildVaultPositions {
                    child_vault_addresses,
                    assets,
                } = a
                else {
                    unreachable!()
                };
                for u in child_vault_addresses {
                    sink.put(&[0, 0], &u.0);
                }
                sink.word(&[0, 1], child_vault_addresses.len() as u64);
                for asset in assets {
                    sink.put(&[1, 0], &asset.0.to_le_bytes());
                }
                sink.word(&[1, 1], assets.len() as u64);
            }
        }
        14 => {
            for a in rows {
                let Action::Order {
                    orders,
                    grouping,
                    builder,
                } = a
                else {
                    unreachable!()
                };
                for o in orders {
                    emit_order(&mut sink, &[0, 0], o);
                }
                sink.word(&[0, 1], orders.len() as u64);
                match grouping {
                    Grouping::Na => sink.word(&[1, 1], 0),
                    Grouping::NormalTpsl => sink.word(&[1, 1], 1),
                    Grouping::PositionTpsl => sink.word(&[1, 1], 2),
                    Grouping::Priority(v) => {
                        sink.put(&[1, 0], &v.to_le_bytes());
                        sink.word(&[1, 1], 3);
                    }
                }
                emit_order_builder(&mut sink, &[2], builder);
            }
        }
        16 => {
            for a in rows {
                let Action::RegisterValidator {
                    validator,
                    signature,
                    cold_user,
                    cold_user_signature,
                    nonce,
                } = a
                else {
                    unreachable!()
                };
                sink.put(&[0], &validator.0);
                sink.put(&[1], &signature.r_bytes.0);
                sink.put(&[1], &signature.s_bytes.0);
                sink.put(&[2], &cold_user.0);
                emit_sig(&mut sink, &[3], cold_user_signature);
                sink.word(&[4], *nonce);
            }
        }
        17 => {
            let to_ip = |ip: &ProfileIp| ip.0.octets().to_vec();
            return single_pfield(
                ThreeWay,
                rows.iter().map(|a| {
                    let Action::CValidator(op) = a else {
                        unreachable!()
                    };
                    match op {
                        ValidatorOperation::Register(r) => PField::Alternative(
                            0,
                            vec![
                                PField::Group(vec![
                                    PField::Value(to_ip(&r.profile.node_ip)),
                                    p_str(&r.profile.name),
                                    p_str(&r.profile.description),
                                    p_bool(r.profile.delegations_disabled),
                                    p_u64(r.profile.commission_bps),
                                    p_bytes(&r.profile.signer.0),
                                ]),
                                p_bool(r.unjailed),
                                p_u64(r.initial_wei),
                            ],
                        ),
                        ValidatorOperation::ChangeProfile(cp) => PField::Alternative(
                            1,
                            vec![
                                PField::Optional(cp.node_ip.as_ref().map(to_ip)),
                                p_opt_str(&cp.name),
                                p_opt_str(&cp.description),
                                p_bool(cp.unjailed),
                                p_opt_bool(cp.disable_delegations),
                                p_opt_u64(cp.commission_bps),
                                p_opt_addr(cp.signer.map(|u| u.0)),
                            ],
                        ),
                        ValidatorOperation::Unregister(_) => PField::Alternative(2, vec![]),
                    }
                }),
            );
        }
        18 => {
            for a in rows {
                let Action::ScheduleCancel { time } = a else {
                    unreachable!()
                };
                sink.tagged(&[0], time.is_some(), |s, q| s.word(q, time.unwrap()));
            }
        }
        20 => {
            use super::named_checkpoint_typed::vote_trackers::actions::GlobalAction;
            let mut ps = Vec::with_capacity(rows.len());
            for a in rows {
                let Action::VoteGlobal(v) = a else {
                    unreachable!()
                };
                let ga = match v {
                    GlobalVote::B(n) => GlobalAction::LowerB(*n),
                    GlobalVote::K(b) => GlobalAction::LowerK(*b),
                };
                ps.push(global_action_to_vtg_p(&ga)?);
            }
            return Some(reduce_p_values(&ps));
        }
        21 => {
            return single_pfield(
                OuterVote,
                rows.iter().map(|a| {
                    let Action::ValidatorL1Vote(v) = a else {
                        unreachable!()
                    };
                    match v {
                        ValidatorVote::D(s) => PField::Alternative(0, vec![p_str(s)]),
                        ValidatorVote::Q((u, b)) => {
                            PField::Alternative(1, vec![p_bytes(&u.0), p_bool(*b)])
                        }
                        ValidatorVote::E(st) => PField::Alternative(
                            6,
                            vec![
                                p_u64(st.token),
                                p_bytes(&st.technical_staker.0),
                                p_bytes(&st.treasury_staker.0),
                                p_bytes(&st.treasury_evm_address.0),
                                p_bytes(&st.evm_rebalance_contract.0),
                            ],
                        ),
                    }
                }),
            );
        }
        23 => {
            return reduce_field_lists(
                [OptionAddress],
                rows.iter().map(|a| {
                    let Action::ValidatorL1Status { v } = a else {
                        unreachable!()
                    };
                    [Some(p_opt_addr(v.map(|u| u.0)))]
                }),
            );
        }
        24 => {
            let c0 = single_pfield(
                MapBytes,
                rows.iter().map(|a| {
                    let Action::ValidatorL1UpdateReferenceOracle { oracle_pxs, .. } = a else {
                        unreachable!()
                    };
                    p_map_str_str(oracle_pxs)
                }),
            )?;
            let c1 = single_pfield(
                MapBytes,
                rows.iter().map(|a| {
                    let Action::ValidatorL1UpdateReferenceOracle {
                        external_perp_pxs, ..
                    } = a
                    else {
                        unreachable!()
                    };
                    p_map_str_str(external_perp_pxs)
                }),
            )?;
            let c2 = reduce_field_lists(
                [OptionBytes, OptionBytes],
                rows.iter().map(|a| {
                    let Action::ValidatorL1UpdateReferenceOracle { scalar_updates, .. } = a else {
                        unreachable!()
                    };
                    [
                        Some(p_opt_str(&scalar_updates.usdt_usdc_px)),
                        Some(p_opt_str(&scalar_updates.native_px)),
                    ]
                }),
            )?;
            return Some(opt_group([Some(c0), Some(c1), Some(c2)]));
        }
        25 => {
            for a in rows {
                let Action::SetGlobal {
                    pxs,
                    external_perp_pxs,
                    usdt_usdc_px,
                    native_px,
                } = a
                else {
                    unreachable!()
                };
                for (l, r) in pxs {
                    sink.tagged(&[0, 0, 0], l.is_some(), |s, q| {
                        s.string(q, l.as_deref().unwrap())
                    });
                    sink.tagged(&[0, 0, 0], r.is_some(), |s, q| {
                        s.string(q, r.as_deref().unwrap())
                    });
                    sink.word(&[0, 0, 1], 2);
                }
                sink.word(&[0, 1], pxs.len() as u64);
                for (k, v) in external_perp_pxs {
                    sink.string(&[1, 0], k);
                    sink.string(&[1, 1], v);
                }
                sink.word(&[1, 2], external_perp_pxs.len() as u64);
                sink.tagged(&[2], usdt_usdc_px.is_some(), |s, q| {
                    s.string(q, usdt_usdc_px.as_deref().unwrap())
                });
                sink.tagged(&[3], native_px.is_some(), |s, q| {
                    s.string(q, native_px.as_deref().unwrap())
                });
            }
        }
        27 => {
            // sparse::sixteen: RegisterToken => arm 0 (child 0), EnableQuoteToken => arm 14 (child 32), tags => child 34.
            for a in rows {
                let Action::SpotDeploy(op) = a else {
                    unreachable!()
                };
                match op {
                    SpotDeploy::RegisterToken(t) => {
                        sink.string(&[0, 0], &t.name);
                        sink.put(&[0, 1], &[t.sz_decimals.0]);
                        sink.put(&[0, 2], &[t.wei_decimals.0]);
                        sink.word(&[34], 0);
                    }
                    SpotDeploy::EnableQuoteToken(t) => {
                        sink.word(&[32], t.token);
                        sink.word(&[34], 14);
                    }
                }
            }
        }
        28 => {
            for a in rows {
                let Action::SpotUser { toggle_spot_dusting } = a else {
                    unreachable!()
                };
                sink.flag(&[0], toggle_spot_dusting.opt_out);
                sink.word(&[1], 0);
            }
        }
        29 => {
            return reduce_field_lists(
                [Raw32, U8, Bytes, Bytes, Bytes, Raw8],
                rows.iter().map(|a| {
                    let Action::SpotSend {
                        signature_chain_id,
                        hyperliquid_chain,
                        destination,
                        token,
                        amount,
                        time,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_bytes(&u256_le(signature_chain_id.0))),
                        Some(p_u8(hyperliquid_chain.0 as u8)),
                        Some(p_str(destination)),
                        Some(p_str(token)),
                        Some(p_str(amount)),
                        Some(p_u64(*time)),
                    ]
                }),
            );
        }
        30 => {
            for a in rows {
                let Action::SignValidatorSetUpdate {
                    validator_set,
                    signature,
                } = a
                else {
                    unreachable!()
                };
                emit_validator_set(&mut sink, &[0], validator_set);
                emit_sig(&mut sink, &[1], signature);
            }
        }
        31 => {
            return reduce_field_lists(
                [Address, OptionBytes],
                rows.iter().map(|a| {
                    let Action::SubAccountModify {
                        sub_account_user,
                        name,
                    } = a
                    else {
                        unreachable!()
                    };
                    [Some(p_bytes(&sub_account_user.0)), Some(p_opt_str(name))]
                }),
            );
        }
        32 | 44 => {
            for a in rows {
                let (addr, flag, usd) = match a {
                    Action::SubAccountTransfer {
                        sub_account_user,
                        is_deposit,
                        usd,
                    } => (sub_account_user, *is_deposit, *usd),
                    Action::VaultTransfer {
                        vault_address,
                        is_deposit,
                        usd,
                    } => (vault_address, *is_deposit, *usd),
                    _ => unreachable!(),
                };
                sink.put(&[0], &addr.0);
                sink.flag(&[1], flag);
                sink.word(&[2], usd);
            }
        }
        33 => {
            return reduce_field_lists(
                [Address, U8, Bytes, Bytes],
                rows.iter().map(|a| {
                    let Action::SubAccountSpotTransfer {
                        sub_account_user,
                        is_deposit,
                        token,
                        amount,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_bytes(&sub_account_user.0)),
                        Some(p_bool(*is_deposit)),
                        Some(p_str(token)),
                        Some(p_str(amount)),
                    ]
                }),
            );
        }
        34 => {
            for a in rows {
                let Action::TokenDelegate {
                    signature_chain_id,
                    hyperliquid_chain,
                    validator,
                    wei,
                    is_undelegate,
                    nonce,
                } = a
                else {
                    unreachable!()
                };
                sink.put(&[0], &u256_le(signature_chain_id.0));
                sink.put(&[1], &[hyperliquid_chain.0 as u8]);
                sink.put(&[2], &validator.0);
                sink.word(&[3], *wei);
                sink.flag(&[4], *is_undelegate);
                sink.word(&[5], *nonce);
            }
        }
        35 => {
            for a in rows {
                let Action::TwapCancel { asset, twap_id } = a else {
                    unreachable!()
                };
                sink.put(&[0], &asset.0.to_le_bytes());
                sink.word(&[1], *twap_id);
            }
        }
        36 => {
            for a in rows {
                let Action::TwapOrder { twap, details } = a else {
                    unreachable!()
                };
                sink.put(&[0, 0], &twap.asset.0.to_le_bytes());
                sink.flag(&[0, 1], twap.is_buy);
                sink.word(&[0, 2], twap.size.0);
                sink.flag(&[0, 3], twap.reduce_only);
                sink.word(&[0, 4], twap.minutes);
                sink.flag(&[0, 5], twap.randomize);
                sink.tagged(&[1], details.is_some(), |s, q| {
                    let TwapDetails { t, s: sp } = details.as_ref().unwrap();
                    s.tagged(&path_at(q, 0), t.is_some(), |s, p0| {
                        let trig = t.as_ref().unwrap();
                        s.string(&path_at(p0, 0), &trig.p);
                        s.flag(&path_at(p0, 1), trig.a);
                    });
                    s.tagged(&path_at(q, 1), sp.is_some(), |s, p1| {
                        s.string(p1, sp.as_deref().unwrap());
                    });
                });
            }
        }
        37 => {
            for a in rows {
                let Action::UpdateIsolatedMargin {
                    asset,
                    is_buy,
                    ntli,
                } = a
                else {
                    unreachable!()
                };
                sink.put(&[0], &asset.0.to_le_bytes());
                sink.flag(&[1], *is_buy);
                sink.put(&[2], &ntli.0.to_le_bytes());
            }
        }
        38 => {
            return reduce_field_lists(
                [Raw4, Bytes],
                rows.iter().map(|a| {
                    let Action::TopUpIsolatedOnlyMargin { asset, leverage } = a else {
                        unreachable!()
                    };
                    [Some(p_u32(asset.0)), Some(p_str(leverage))]
                }),
            );
        }
        39 => {
            for a in rows {
                let Action::UpdateLeverage {
                    asset,
                    is_cross,
                    leverage,
                } = a
                else {
                    unreachable!()
                };
                sink.put(&[0], &asset.0.to_le_bytes());
                sink.flag(&[1], *is_cross);
                sink.put(&[2], &leverage.0.get().to_le_bytes());
            }
        }
        40 | 48 => {
            return reduce_field_lists(
                [Raw32, U8, Bytes, Bytes, Raw8],
                rows.iter().map(|a| {
                    let (cid, chain, dest, amt, time) = match a {
                        Action::UsdSend {
                            signature_chain_id,
                            hyperliquid_chain,
                            destination,
                            amount,
                            time,
                        }
                        | Action::Withdraw3 {
                            signature_chain_id,
                            hyperliquid_chain,
                            destination,
                            amount,
                            time,
                        } => (signature_chain_id, hyperliquid_chain, destination, amount, *time),
                        _ => unreachable!(),
                    };
                    [
                        Some(p_bytes(&u256_le(cid.0))),
                        Some(p_u8(chain.0 as u8)),
                        Some(p_str(dest)),
                        Some(p_str(amt)),
                        Some(p_u64(time)),
                    ]
                }),
            );
        }
        41 => {
            for a in rows {
                let Action::ValidatorSignWithdrawal {
                    user,
                    destination,
                    usd,
                    nonce,
                    signature,
                } = a
                else {
                    unreachable!()
                };
                sink.put(&[0], &user.0);
                sink.put(&[1], &destination.0);
                sink.word(&[2], *usd);
                sink.word(&[3], *nonce);
                emit_sig(&mut sink, &[4], signature);
            }
        }
        42 | 58 => {
            for a in rows {
                let (addr, val) = match a {
                    Action::VaultDistribute { vault_address, usd } => (vault_address, *usd),
                    Action::DeployerSendToEvmForFrozenUser { frozen_user, token } => {
                        (frozen_user, *token)
                    }
                    _ => unreachable!(),
                };
                sink.put(&[0], &addr.0);
                sink.word(&[1], val);
            }
        }
        43 => {
            return reduce_field_lists(
                [Address, OptionU8, OptionU8],
                rows.iter().map(|a| {
                    let Action::VaultModify {
                        vault_address,
                        allow_deposits,
                        always_close_on_withdraw,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_bytes(&vault_address.0)),
                        Some(p_opt_bool(*allow_deposits)),
                        Some(p_opt_bool(*always_close_on_withdraw)),
                    ]
                }),
            );
        }
        45 => {
            for a in rows {
                let Action::VoteEthDeposit { user, usd, eth_id } = a else {
                    unreachable!()
                };
                sink.put(&[0], &user.0);
                sink.word(&[1], *usd);
                sink.word(&[2, 0], eth_id.block);
                sink.word(&[2, 1], eth_id.transaction);
                sink.byte_enum(&[2, 2], eth_event_disc(eth_id.event));
                sink.word(&[2, 3], eth_id.index);
                sink.put(&[2, 4], &eth_id.hash.0);
            }
        }
        46 => {
            for a in rows {
                let Action::VoteEthFinalizedValidatorSetUpdate { validator_set } = a else {
                    unreachable!()
                };
                emit_validator_set(&mut sink, &[0], validator_set);
            }
        }
        47 => {
            for a in rows {
                let Action::VoteEthFinalizedWithdrawal {
                    user,
                    destination,
                    nonce,
                    usd,
                    eth_tx_hash,
                } = a
                else {
                    unreachable!()
                };
                sink.put(&[0], &user.0);
                sink.put(&[1], &destination.0);
                sink.word(&[2], *nonce);
                sink.word(&[3], *usd);
                sink.put(&[4], &eth_tx_hash.0);
            }
        }
        49 => {
            return reduce_field_lists(
                [Raw32, U8, Bytes, Bytes, Tag4, Raw8],
                rows.iter().map(|a| {
                    let Action::GovPropose {
                        signature_chain_id,
                        hyperliquid_chain,
                        title,
                        description,
                        category,
                        nonce,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_bytes(&u256_le(signature_chain_id.0))),
                        Some(p_u8(hyperliquid_chain.0 as u8)),
                        Some(p_str(title)),
                        Some(p_str(description)),
                        Some(p_u8(cat_disc(*category))),
                        Some(p_u64(*nonce)),
                    ]
                }),
            );
        }
        50 => {
            return reduce_field_lists(
                [Raw32, U8, Raw32, Tag3, Raw8],
                rows.iter().map(|a| {
                    let Action::GovVote {
                        signature_chain_id,
                        hyperliquid_chain,
                        id,
                        choice,
                        nonce,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_bytes(&u256_le(signature_chain_id.0))),
                        Some(p_u8(hyperliquid_chain.0 as u8)),
                        Some(p_bytes(&id.0)),
                        Some(p_u8(choice_disc(*choice))),
                        Some(p_u64(*nonce)),
                    ]
                }),
            );
        }
        51 => {
            return reduce_field_lists(
                [Raw32, U8, Bytes, U8, Raw8],
                rows.iter().map(|a| {
                    let Action::UsdClassTransfer {
                        signature_chain_id,
                        hyperliquid_chain,
                        amount,
                        to_perp,
                        nonce,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_bytes(&u256_le(signature_chain_id.0))),
                        Some(p_u8(hyperliquid_chain.0 as u8)),
                        Some(p_str(amount)),
                        Some(p_bool(*to_perp)),
                        Some(p_u64(*nonce)),
                    ]
                }),
            );
        }
        52 => {
            if depth >= MAX_ACTION_INDIRECTIONS {
                return None;
            }
            let mut raw = ColStream::new();
            let mut sig_sink = Sink::default();
            let mut a_col = ColStream::new();
            let mut b_col = ColStream::new();
            let mut nested = Vec::with_capacity(rows.len());
            for a in rows {
                let Action::MultiSig {
                    signature_chain_id,
                    signatures,
                    payload,
                } = a
                else {
                    unreachable!()
                };
                raw.append(&u256_le(signature_chain_id.0));
                for sig in signatures {
                    emit_sig(&mut sig_sink, &[0], sig);
                }
                sig_sink.word(&[1], signatures.len() as u64);
                a_col.append(&payload.multi_sig_user.0);
                b_col.append(&payload.outer_signer.0);
                nested.push(payload.action.0.as_ref());
            }
            let detail = opt_group([
                a_col.finish(),
                b_col.finish(),
                Some(project_actions(&nested, depth + 1)?),
            ]);
            return Some(opt_group([raw.finish(), Some(sig_sink.finish()), Some(detail)]));
        }
        53 => {
            return reduce_field_lists(
                [Raw32, U8, Bytes, Raw8],
                rows.iter().map(|a| {
                    let Action::ConvertToMultiSigUser {
                        signature_chain_id,
                        hyperliquid_chain,
                        signers,
                        nonce,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_bytes(&u256_le(signature_chain_id.0))),
                        Some(p_u8(hyperliquid_chain.0 as u8)),
                        Some(p_str(signers)),
                        Some(p_u64(*nonce)),
                    ]
                }),
            );
        }
        54 => {
            return reduce_field_lists(
                [Raw32, U8, Bytes, Address, Raw8],
                rows.iter().map(|a| {
                    let Action::ApproveBuilderFee {
                        signature_chain_id,
                        hyperliquid_chain,
                        max_fee_rate,
                        builder,
                        nonce,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_bytes(&u256_le(signature_chain_id.0))),
                        Some(p_u8(hyperliquid_chain.0 as u8)),
                        Some(p_str(max_fee_rate)),
                        Some(p_bytes(&builder.0)),
                        Some(p_u64(*nonce)),
                    ]
                }),
            );
        }
        55 => {
            return reduce_field_lists(
                [Bytes, Bytes, Bytes, Bytes],
                rows.iter().map(|a| {
                    let Action::StartFeeTrial {
                        perp_add_base_rate,
                        perp_cross_base_rate,
                        spot_add_base_rate,
                        spot_cross_base_rate,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_str(perp_add_base_rate)),
                        Some(p_str(perp_cross_base_rate)),
                        Some(p_str(spot_add_base_rate)),
                        Some(p_str(spot_cross_base_rate)),
                    ]
                }),
            );
        }
        56 => {
            return reduce_field_lists(
                [Tag4, U64, OptionU64],
                rows.iter().map(|a| {
                    let Action::SystemBole {
                        operation,
                        token,
                        wei,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_u8(op_disc(*operation))),
                        Some(p_u64(*token)),
                        Some(p_opt_u64(*wei)),
                    ]
                }),
            );
        }
        57 => {
            for a in rows {
                let Action::SystemSpotSend {
                    destination,
                    token,
                    wei,
                } = a
                else {
                    unreachable!()
                };
                sink.put(&[0], &destination.0);
                sink.word(&[1], *token);
                sink.word(&[2], *wei);
            }
        }
        59 => {
            for a in rows {
                let Action::SystemUsdClassTransfer { ntl, to_perp } = a else {
                    unreachable!()
                };
                sink.word(&[0], *ntl);
                sink.flag(&[1], *to_perp);
            }
        }
        60 => {
            // #115 live memory: UnjailSelf=0, JailSelf=1, VoteJail=2.
            for a in rows {
                let Action::CSigner(op) = a else {
                    unreachable!()
                };
                match op {
                    SignerOperation::UnjailSelf(_) => sink.word(&[2], 0),
                    SignerOperation::JailSelf(_) => sink.word(&[2], 1),
                    SignerOperation::VoteJail(vj) => {
                        sink.put(&[0], &vj.signer.0);
                        sink.clock(&[1], vj.jail_until);
                        sink.word(&[2], 2);
                    }
                }
            }
        }
        61 | 62 => {
            for a in rows {
                let (cid, chain, wei, nonce) = match a {
                    Action::CWithdraw {
                        signature_chain_id,
                        hyperliquid_chain,
                        wei,
                        nonce,
                    }
                    | Action::CDeposit {
                        signature_chain_id,
                        hyperliquid_chain,
                        wei,
                        nonce,
                    } => (signature_chain_id, hyperliquid_chain, *wei, *nonce),
                    _ => unreachable!(),
                };
                sink.put(&[0], &u256_le(cid.0));
                sink.put(&[1], &[chain.0 as u8]);
                sink.word(&[2], wei);
                sink.word(&[3], nonce);
            }
        }
        63 => {
            for a in rows {
                let Action::CUserModify {
                    signature_chain_id,
                    hyperliquid_chain,
                    extend_long_term_staking,
                    nonce,
                } = a
                else {
                    unreachable!()
                };
                sink.put(&[0], &u256_le(signature_chain_id.0));
                sink.put(&[1], &[hyperliquid_chain.0 as u8]);
                sink.flag(&[2], *extend_long_term_staking);
                sink.word(&[3], *nonce);
            }
        }
        65 => {
            for a in rows {
                let Action::EvmUserModify { using_big_blocks } = a else {
                    unreachable!()
                };
                sink.tagged(&[0], using_big_blocks.is_some(), |s, q| {
                    s.flag(q, using_big_blocks.unwrap())
                });
            }
        }
        66 => {
            return reduce_field_lists(
                [U64, OptionAddress],
                rows.iter().map(|a| {
                    let Action::ReserveRequestWeight {
                        weight,
                        destination,
                    } = a
                    else {
                        unreachable!()
                    };
                    [Some(p_u64(*weight)), Some(p_opt_addr(destination.map(|u| u.0)))]
                }),
            );
        }
        67 => {
            for a in rows {
                let Action::FinalizeEvmContract { token, input } = a else {
                    unreachable!()
                };
                sink.word(&[0], *token);
                match input {
                    FinalizeInput::Create(n) => {
                        sink.word(&[1, 0], n.nonce);
                        sink.word(&[1, 1], 0);
                    }
                    FinalizeInput::FirstStorageSlot => sink.word(&[1, 1], 1),
                    FinalizeInput::CustomStorageSlot => sink.word(&[1, 1], 2),
                }
            }
        }
        68 => {
            // action68::payload starts: arm 3 (HaltTrading) => children 12..14, arm 14 (DisableDex) => child 27, tags => child 38.
            for a in rows {
                let Action::PerpDeploy(op) = a else {
                    unreachable!()
                };
                match op {
                    PerpDeploy::HaltTrading(ht) => {
                        sink.string(&[12], &ht.coin);
                        sink.flag(&[13], ht.is_halted);
                        sink.word(&[38], 3);
                    }
                    PerpDeploy::DisableDex(name) => {
                        sink.string(&[27], name);
                        sink.word(&[38], 14);
                    }
                }
            }
        }
        69 => {
            return reduce_field_lists(
                [Raw32, U8, Bytes, Bytes, Bytes, Bytes, Bytes, Bytes, Raw8],
                rows.iter().map(|a| {
                    let Action::SendAsset {
                        signature_chain_id,
                        hyperliquid_chain,
                        destination,
                        source_dex,
                        destination_dex,
                        token,
                        amount,
                        from_sub_account,
                        nonce,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_bytes(&u256_le(signature_chain_id.0))),
                        Some(p_u8(hyperliquid_chain.0 as u8)),
                        Some(p_str(destination)),
                        Some(p_str(source_dex)),
                        Some(p_str(destination_dex)),
                        Some(p_str(token)),
                        Some(p_str(amount)),
                        Some(p_str(from_sub_account)),
                        Some(p_u64(*nonce)),
                    ]
                }),
            );
        }
        70 => {
            for a in rows {
                let Action::SystemApproveBuilderFee {
                    max_fee_rate,
                    builder,
                } = a
                else {
                    unreachable!()
                };
                sink.word(&[0], *max_fee_rate);
                sink.put(&[1], &builder.0);
            }
        }
        71 => {
            return reduce_field_lists(
                [Address, OptionAddress, OptionU64, OptionU64, U64, U64],
                rows.iter().map(|a| {
                    let Action::SystemSendAsset {
                        destination,
                        from_sub_account,
                        source_dex_or_spot,
                        destination_dex_or_spot,
                        token,
                        wei,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_bytes(&destination.0)),
                        Some(p_opt_addr(from_sub_account.map(|u| u.0))),
                        Some(p_opt_u64(*source_dex_or_spot)),
                        Some(p_opt_u64(*destination_dex_or_spot)),
                        Some(p_u64(*token)),
                        Some(p_u64(*wei)),
                    ]
                }),
            );
        }
        74 => {
            return reduce_field_lists(
                [Tag4, U64, OptionBytes],
                rows.iter().map(|a| {
                    let Action::BorrowLend {
                        operation,
                        token,
                        amount,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_u8(op_disc(*operation))),
                        Some(p_u64(*token)),
                        Some(p_opt_str(amount)),
                    ]
                }),
            );
        }
        75 => {
            return reduce_field_lists(
                [
                    Raw32, U8, Bytes, Bytes, Bytes, Bytes, Tag2, Raw4, U64, Bytes, Raw8,
                ],
                rows.iter().map(|a| {
                    let Action::SendToEvmWithData {
                        signature_chain_id,
                        hyperliquid_chain,
                        token,
                        amount,
                        source_dex,
                        destination_recipient,
                        address_encoding,
                        destination_chain_id,
                        gas_limit,
                        data,
                        nonce,
                    } = a
                    else {
                        unreachable!()
                    };
                    let enc = match address_encoding {
                        AddressEncoding::Hex => 0,
                        AddressEncoding::Base58 => 1,
                    };
                    [
                        Some(p_bytes(&u256_le(signature_chain_id.0))),
                        Some(p_u8(hyperliquid_chain.0 as u8)),
                        Some(p_str(token)),
                        Some(p_str(amount)),
                        Some(p_str(source_dex)),
                        Some(p_str(destination_recipient)),
                        Some(p_u8(enc)),
                        Some(p_u32(destination_chain_id.0)),
                        Some(p_u64(*gas_limit)),
                        Some(p_bytes(&data.0)),
                        Some(p_u64(*nonce)),
                    ]
                }),
            );
        }
        77 => {
            for a in rows {
                let Action::UserSetAbstraction {
                    signature_chain_id,
                    hyperliquid_chain,
                    user,
                    abstraction,
                    nonce,
                } = a
                else {
                    unreachable!()
                };
                sink.put(&[0], &u256_le(signature_chain_id.0));
                sink.put(&[1], &[hyperliquid_chain.0 as u8]);
                sink.put(&[2], &user.0);
                sink.byte_enum(&[3], u64::from(abs_disc(*abstraction)));
                sink.word(&[4], *nonce);
            }
        }
        78 => {
            for a in rows {
                let Action::AgentSetAbstraction { abstraction } = a else {
                    unreachable!()
                };
                sink.byte_enum(&[0], u64::from(abs_disc(*abstraction)));
            }
        }
        79 => {
            for a in rows {
                let Action::UserOutcome(op) = a else {
                    unreachable!()
                };
                match op {
                    UserOutcome::SplitOutcome(s) => {
                        sink.word(&[0], s.outcome);
                        sink.string(&[1], &s.amount);
                        sink.word(&[9], 0);
                    }
                    UserOutcome::MergeOutcome(m) => {
                        sink.word(&[2], m.outcome);
                        sink.tagged(&[3], m.amount.is_some(), |s, q| {
                            s.string(q, m.amount.as_deref().unwrap())
                        });
                        sink.word(&[9], 1);
                    }
                    UserOutcome::MergeQuestion(m) => {
                        sink.word(&[4], m.question);
                        sink.tagged(&[5], m.amount.is_some(), |s, q| {
                            s.string(q, m.amount.as_deref().unwrap())
                        });
                        sink.word(&[9], 2);
                    }
                    UserOutcome::NegateOutcome(n) => {
                        sink.word(&[6], n.question);
                        sink.word(&[7], n.outcome);
                        sink.string(&[8], &n.amount);
                        sink.word(&[9], 3);
                    }
                }
            }
        }
        80 => {
            return reduce_field_lists(
                [U64, Bytes, OptionU64],
                rows.iter().map(|a| {
                    let Action::GossipPriorityBid {
                        slot_id,
                        ip,
                        max_gas,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_u64(*slot_id)),
                        Some(p_str(ip)),
                        Some(p_opt_u64(*max_gas)),
                    ]
                }),
            );
        }
        81 => {
            return reduce_field_lists(
                [Bytes, Bytes, Bytes, Bytes, Bytes, Bytes, Raw8],
                rows.iter().map(|a| {
                    let Action::AgentSendAsset {
                        destination,
                        source_dex,
                        destination_dex,
                        token,
                        amount,
                        from_sub_account,
                        nonce,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_str(destination)),
                        Some(p_str(source_dex)),
                        Some(p_str(destination_dex)),
                        Some(p_str(token)),
                        Some(p_str(amount)),
                        Some(p_str(from_sub_account)),
                        Some(p_u64(*nonce)),
                    ]
                }),
            );
        }
        82 => {
            return reduce_field_lists(
                [Bytes, U64, U8],
                rows.iter().map(|a| {
                    let Action::Hip3LiquidatorTransfer {
                        dex,
                        ntl,
                        is_deposit,
                    } = a
                    else {
                        unreachable!()
                    };
                    [
                        Some(p_str(dex)),
                        Some(p_u64(*ntl)),
                        Some(p_bool(*is_deposit)),
                    ]
                }),
            );
        }
        83 => {
            for a in rows {
                let Action::L1ValidatorVoteBridgeDeposit { action } = a else {
                    unreachable!()
                };
                emit_deposit(&mut sink, &[0], action);
            }
        }
        84 => {
            for a in rows {
                let Action::AuthorizeAqav2Role { token, role } = a else {
                    unreachable!()
                };
                sink.word(&[0], *token);
                let disc = match role {
                    Role::Technical => 0,
                    Role::Treasury => 1,
                };
                sink.byte_enum(&[1], disc);
            }
        }
        85 => {
            for a in rows {
                let Action::StakingLinkDisableTradingUser {
                    signature_chain_id,
                    hyperliquid_chain,
                    trading_user,
                    nonce,
                } = a
                else {
                    unreachable!()
                };
                sink.put(&[0], &u256_le(signature_chain_id.0));
                sink.put(&[1], &[hyperliquid_chain.0 as u8]);
                sink.put(&[2], &trading_user.0);
                sink.word(&[3], *nonce);
            }
        }
        86 | 87 => {
            for a in rows {
                let (height, hash, sig) = match a {
                    Action::VoteL1Hash {
                        height,
                        l1_hash,
                        signature,
                    } => (*height, l1_hash, signature),
                    Action::VoteAbciDigest {
                        height,
                        abci_digest,
                        signature,
                    } => (*height, abci_digest, signature),
                    _ => unreachable!(),
                };
                sink.word(&[0], height);
                sink.put(&[1], &hash.0);
                emit_sig(&mut sink, &[2], sig);
            }
        }
        88 => {
            // 0x4436c80: Activate => tag 0 + venue_name bytes, Deactivate => tag 1.
            for a in rows {
                let Action::ActivateOutcomeDeployer(op) = a else {
                    unreachable!()
                };
                match op {
                    OutcomeDeployer::Activate(act) => {
                        sink.string(&[0], &act.venue_name);
                        sink.word(&[1], 0);
                    }
                    OutcomeDeployer::Deactivate(_) => sink.word(&[1], 1),
                }
            }
        }
        89 => {
            for a in rows {
                let Action::TrailingStop {
                    asset,
                    is_buy,
                    sz,
                    reduce_only,
                    retracement,
                    activation_px,
                } = a
                else {
                    unreachable!()
                };
                sink.put(&[0], &asset.0.to_le_bytes());
                sink.flag(&[1], *is_buy);
                sink.string(&[2], sz);
                sink.flag(&[3], *reduce_only);
                match retracement {
                    Retracement::Pct(s) => {
                        sink.string(&[4, 0], s);
                        sink.word(&[4, 2], 0);
                    }
                    Retracement::Px(s) => {
                        sink.string(&[4, 1], s);
                        sink.word(&[4, 2], 1);
                    }
                }
                sink.tagged(&[5], activation_px.is_some(), |s, q| {
                    s.string(q, activation_px.as_deref().unwrap())
                });
            }
        }
        90 => {
            return reduce_field_lists(
                [Bytes, InnerVote],
                rows.iter().map(|a| {
                    let Action::OutcomeDeploy { venue, operation } = a else {
                        unreachable!()
                    };
                    let OutcomeDeploy::ChangeOutcomeDescription(d) = operation;
                    let vk = VoteKey::V4(d.outcome, d.description.as_str());
                    [Some(p_str(venue)), VoteProjection::new(&vk).map(PField::Vote)]
                }),
            );
        }
        91 => {
            for a in rows {
                let Action::CDeposit2 { wei } = a else {
                    unreachable!()
                };
                sink.word(&[0], *wei);
            }
        }
        _ => return None,
    }
    Some(sink.finish())
}

fn project_actions(rows: &[&Action], depth: usize) -> Option<Node> {
    let mut groups: BTreeMap<u64, Vec<&Action>> = BTreeMap::new();
    let mut tags = ColStream::new();
    for &action in rows {
        let idx = action_index(action);
        groups.entry(idx).or_default().push(action);
        tags.word(idx);
    }
    let mut children = Vec::with_capacity(groups.len() + 1);
    for (idx, members) in groups {
        children.push(ReductionRow {
            index: idx,
            value: project_variant(idx, &members, depth)?,
        });
    }
    children.push(ReductionRow {
        index: 92,
        value: tags.finish()?,
    });
    Some(Node::Nested(children))
}

fn project_delayed_rows(rows: &[&DelayedAction]) -> Option<Node> {
    let mut addrs = ColStream::new();
    let mut heights = ColStream::new();
    let mut tx_idxs = ColStream::new();
    let mut frontends = ColStream::new();
    let mut exp_vals = ColStream::new();
    let mut exp_tags = ColStream::new();
    let mut b_evm = ColStream::new();
    let mut b_user = ColStream::new();
    let mut b_tags = ColStream::new();
    let mut acts = Vec::with_capacity(rows.len());

    for row in rows {
        addrs.append(&row.user.0);
        acts.push(&row.action);
        heights.word(row.id.height);
        tx_idxs.word(row.id.tx_index);
        frontends.append(&[u8::from(row.is_frontend)]);
        match row.expires_after {
            None => exp_tags.word(0),
            Some(v) => {
                exp_vals.word(v);
                exp_tags.word(1);
            }
        }
        match row.broadcaster {
            Broadcaster::Evm(bytes) => {
                b_evm.append(&bytes);
                b_tags.word(0);
            }
            Broadcaster::Broadcaster(u) => {
                b_user.append(&u.0);
                b_tags.word(1);
            }
        }
    }

    Some(opt_group([
        addrs.finish(),
        Some(project_actions(&acts, 0)?),
        Some(opt_group([heights.finish(), tx_idxs.finish()])),
        frontends.finish(),
        Some(opt_group([exp_vals.finish(), exp_tags.finish()])),
        Some(opt_group([b_evm.finish(), b_user.finish(), b_tags.finish()])),
    ]))
}

/// Slot 41 (`action_delayer`, `#115` `0x40c0..0x4138`).
pub(super) fn project_action_delayer(d: &ActionDelayer) -> Option<Node> {
    // [0] delayed_actions: Schedule
    let mut skeys = ColStream::new();
    let mut scounts = ColStream::new();
    let mut all_entries = Vec::new();
    for (time, bucket) in &d.delayed_actions.0 {
        skeys.time(*time);
        scounts.word(bucket.len() as u64);
        all_entries.extend(bucket.iter());
    }
    let records = if all_entries.is_empty() {
        None
    } else {
        Some(project_delayed_rows(&all_entries)?)
    };
    let lists = scounts.finish().map(|n| opt_group([records, Some(n)]));
    let schedule = opt_group([
        skeys.finish(),
        lists,
        Some(word_leaf(d.delayed_actions.0.len() as u64)),
    ]);

    // [1] user_to_n_delayed_actions: UserMap<u64>
    let mut u_keys = ColStream::new();
    let mut u_vals = ColStream::new();
    for (u, &n) in &d.user_to_n_delayed_actions {
        u_keys.append(&u.0);
        u_vals.word(n);
    }
    let counts_map = opt_group([
        u_keys.finish(),
        u_vals.finish(),
        Some(word_leaf(d.user_to_n_delayed_actions.len() as u64)),
    ]);

    // [2] ldb: UserMap<DateTime>
    let mut l_keys = ColStream::new();
    let mut l_vals = ColStream::new();
    for (u, &t) in &d.ldb {
        l_keys.append(&u.0);
        l_vals.time(t);
    }
    let ldb_map = opt_group([
        l_keys.finish(),
        l_vals.finish(),
        Some(word_leaf(d.ldb.len() as u64)),
    ]);

    Some(opt_group([
        Some(schedule),
        Some(counts_map),
        Some(ldb_map),
        Some(word_leaf(d.n_total_delayed_actions)),
        Some(word_leaf(d.max_n_delayed_actions)),
        Some(word_leaf(d.delay_scale.0)),
    ]))
}
