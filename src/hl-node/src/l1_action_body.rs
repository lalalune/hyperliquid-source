//! MessagePack bodies of parsed L1 actions for `send-signed-action`
//! (Linux x86-64 node #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! The L1 route of the signer `0x36c5350` (`0x36aaf10`) hashes the
//! MessagePack form of the `Action` that `0x2bd34f0` read from the JSON. It
//! is written with the map flag set and the human-readable flag clear
//! (RE-005-node115-action-named-wire), which is `rmp_serde::to_vec_named`.
//! The reader and the writer are separate reconstructed crates with their
//! own types, so each covered payload is copied field by field here. A
//! payload that is not covered returns `None` and the command stops
//! before it signs.
use node115_alt_trading_action_deserialize as r;
use node115_alt_trading_action_serialize as w;

/// The named MessagePack body of `action`, or `None` when its payload is
/// not covered by this conversion.
pub fn encode(action: &r::Action) -> Option<Vec<u8>> {
    let action = convert(action)?;
    Some(rmp_serde::to_vec_named(&action).expect("an action body always encodes"))
}

/// Indices (into the 92-entry tables) of the payloads `encode` covers.
pub const COVERED: [usize; 64] = [
    2, 3, 4, 6, 7, 8, 9, 10, 12, 13, 14, 15, 16, 17, 18, 19, 22, 23, 24, 25, 26, 27, 28, 30, 31, 32, 33, 35, 36, 37, 38, 39,
    41, 42, 43, 44, 45, 46, 47, 55, 56, 57, 58, 59, 60, 64, 65, 66, 67, 70, 71, 74, 78, 79, 80, 81, 82, 83, 84, 86,
    87, 88, 89, 91,
];

fn convert(action: &r::Action) -> Option<w::Action> {
    use r::Action as A;
    use w::payloads as p;
    Some(match action {
        A::BatchModify(a) => w::Action::BatchModify(p::BatchModifyAction {
            modifies: w::unvalidated::UnvalidatedCollection(a.modifies.0.iter().map(modify_wire).collect()),
            a: a.a,
        }),
        A::Cancel(a) => w::Action::Cancel(p::CancelAction {
            cancels: w::unvalidated::UnvalidatedCollection(
                a.cancels.0.iter().map(|c| w::types::Cancel { a: asset(&c.a), o: w::types::Oid(c.o.0) }).collect(),
            ),
            f: a.f,
        }),
        A::CancelByCloid(a) => w::Action::CancelByCloid(p::CancelByCloidAction {
            cancels: w::unvalidated::UnvalidatedCollection(
                a.cancels
                    .0
                    .iter()
                    .map(|c| w::types::CancelByCloid { asset: asset(&c.asset), cloid: cloid(&c.cloid) })
                    .collect(),
            ),
            f: a.f,
        }),
        A::CreateSubAccount(a) => w::Action::CreateSubAccount(p::CreateSubAccountAction { name: text(&a.name) }),
        A::Modify(a) => w::Action::Modify(p::ModifyAction { oid: order_id(&a.oid), order: order(&a.order), a: a.a }),
        A::Order(a) => w::Action::Order(p::OrderAction {
            orders: a.orders.iter().map(order).collect(),
            grouping: grouping(&a.grouping),
            builder: a.builder.as_ref().map(|b| w::types::OrderBuilderInfo {
                b: user(&b.b),
                f: w::types::Decibps(b.f.0),
                s: b.s.iter().map(|s| w::types::SubBuilder { b: user(&s.b), s: w::types::Decibps(s.s.0) }).collect(),
            }),
        }),
        A::RegisterReferrer(a) => w::Action::RegisterReferrer(p::RegisterReferrerAction { code: text(&a.code) }),
        A::ScheduleCancel(a) => {
            w::Action::ScheduleCancel(p::ScheduleCancelAction { time: a.time.as_ref().map(|t| w::types::Nonce(t.0)) })
        }
        A::SetDisplayName(a) => {
            w::Action::SetDisplayName(p::SetDisplayNameAction { display_name: text(&a.display_name) })
        }
        A::SetReferrer(a) => w::Action::SetReferrer(p::SetReferrerAction { code: text(&a.code) }),
        A::TwapCancel(a) => {
            w::Action::TwapCancel(p::TwapCancelAction { a: asset(&a.a), t: w::types::Units(a.t.0) })
        }
        A::TwapOrder(a) => w::Action::TwapOrder(p::TwapOrderAction {
            twap: w::types::Twap {
                asset: a.twap.asset,
                is_buy: a.twap.is_buy,
                sz: a.twap.sz,
                reduce_only: a.twap.reduce_only,
                minutes: a.twap.minutes,
                randomize: a.twap.randomize,
            },
            details: a.details.as_ref().map(|d| w::types::TwapDetailsWire {
                t: d.t.as_ref().map(|t| w::types::TwapTriggerWire { p: text(&t.p), a: t.a }),
                s: d.s.as_ref().map(text),
            }),
        }),
        A::UpdateIsolatedMargin(a) => w::Action::UpdateIsolatedMargin(p::UpdateIsolatedMarginAction {
            asset: asset(&a.asset),
            is_buy: a.is_buy,
            ntli: w::types::Plain(a.ntli.0),
        }),
        A::TopUpStrictIsolatedMargin(a) => w::Action::TopUpStrictIsolatedMargin(
            p::TopUpStrictIsolatedMarginAction { asset: asset(&a.asset), leverage: text(&a.leverage) },
        ),
        A::UpdateUserLeverage(a) => w::Action::UpdateUserLeverage(p::UpdateUserLeverageAction {
            asset: asset(&a.asset),
            is_cross: a.is_cross,
            leverage: w::types::Leverage(a.leverage.0),
        }),
        A::ReassessFees(_) => w::Action::ReassessFees(w::user::TestnetReassessFeesAction {}),
        A::EvmUserModify(a) => {
            w::Action::EvmUserModify(p::EvmUserModifyAction { using_big_blocks: a.using_big_blocks })
        }
        A::ReserveRequestWeight(a) => w::Action::ReserveRequestWeight(p::ReserveRequestWeightAction {
            weight: w::types::Units(a.weight.0),
            destination: a.destination.as_ref().map(address),
        }),
        A::CreateVault(a) => w::Action::CreateVault(p::CreateVaultAction {
            name: text(&a.name),
            description: text(&a.description),
            initial_usd: units(&a.initial_usd),
            nonce: nonce(&a.nonce),
            max_usdc_fee: a.max_usdc_fee,
        }),
        A::ValidatorL1Stream(a) => {
            w::Action::ValidatorL1Stream(p::ValidatorL1StreamAction { risk_free_rate: text(&a.risk_free_rate) })
        }
        A::SpotUser(r::user::SpotUserAction::ToggleSpotDusting { opt_out }) => {
            w::Action::SpotUser(w::user::SpotUserAction::ToggleSpotDusting { opt_out: *opt_out })
        }
        A::SubAccountModify(a) => w::Action::SubAccountModify(p::SubAccountModifyAction {
            sub_account_user: address(&a.sub_account_user),
            name: a.name.as_ref().map(text),
        }),
        A::SubAccountTransfer(a) => w::Action::SubAccountTransfer(p::SubAccountTransferAction {
            sub_account_user: address(&a.sub_account_user),
            is_deposit: a.is_deposit,
            usd: units(&a.usd),
        }),
        A::SubAccountSpotTransfer(a) => w::Action::SubAccountSpotTransfer(p::SubAccountSpotTransferAction {
            sub_account_user: address(&a.sub_account_user),
            is_deposit: a.is_deposit,
            token: text(&a.token),
            amount: text(&a.amount),
        }),
        A::VaultDistribute(a) => w::Action::VaultDistribute(p::VaultDistributeAction {
            vault_address: address(&a.vault_address),
            usd: units(&a.usd),
        }),
        A::VaultModify(a) => w::Action::VaultModify(p::VaultModifyAction {
            vault_address: address(&a.vault_address),
            allow_deposits: a.allow_deposits,
            always_close_on_withdraw: a.always_close_on_withdraw,
        }),
        A::VaultTransfer(a) => w::Action::VaultTransfer(p::VaultTransferAction {
            vault_address: address(&a.vault_address),
            is_deposit: a.is_deposit,
            usd: units(&a.usd),
        }),
        A::StartFeeTrial(a) => w::Action::StartFeeTrial(p::StartFeeTrialAction {
            perp_add_base_rate: text(&a.perp_add_base_rate),
            perp_cross_base_rate: text(&a.perp_cross_base_rate),
            spot_add_base_rate: text(&a.spot_add_base_rate),
            spot_cross_base_rate: text(&a.spot_cross_base_rate),
        }),
        A::Bole(a) => w::Action::Bole(p::BoleAction {
            operation: bole_operation(&a.operation),
            token: nonce(&a.token),
            amount: a.amount.as_ref().map(text),
        }),
        A::AgentSetAbstraction(a) => {
            w::Action::AgentSetAbstraction(p::AgentSetAbstractionAction { abstraction: abstraction(&a.abstraction) })
        }
        A::UserOutcome(a) => w::Action::UserOutcome(user_outcome(a)),
        A::GossipPriorityBid(a) => w::Action::GossipPriorityBid(p::GossipPriorityBidAction {
            slot_id: units(&a.slot_id),
            ip: text(&a.ip),
            max_gas: a.max_gas.as_ref().map(nonce),
        }),
        A::AgentSendAsset(a) => w::Action::AgentSendAsset(p::AgentSendAssetAction {
            destination: text(&a.destination),
            source_dex: text(&a.source_dex),
            destination_dex: text(&a.destination_dex),
            token: text(&a.token),
            amount: w::types::Amount(a.amount.0.clone()),
            from_sub_account: text(&a.from_sub_account),
            nonce: nonce(&a.nonce),
        }),
        A::Hip3LiquidatorTransfer(a) => w::Action::Hip3LiquidatorTransfer(p::Hip3LiquidatorTransferAction {
            dex: text(&a.dex),
            ntl: units(&a.ntl),
            is_deposit: a.is_deposit,
        }),
        A::AuthorizeAqav2Role(a) => w::Action::AuthorizeAqav2Role(w::deploy::AuthorizeAqav2RoleAction {
            token: w::types::Index(a.token.0.0 as u64),
            role: match a.role {
                r::deploy::Aqav2Role::Technical => w::deploy::Aqav2Role::Technical,
                r::deploy::Aqav2Role::Treasury => w::deploy::Aqav2Role::Treasury,
            },
        }),
        A::TrailingStopOrder(a) => w::Action::TrailingStopOrder(p::TrailingStopOrderAction {
            asset: asset(&a.asset),
            is_buy: a.is_buy,
            sz: text(&a.sz),
            reduce_only: a.reduce_only,
            retracement: match &a.retracement {
                r::types::RetracementWire::Pct(pct) => w::types::RetracementWire::Pct(text(pct)),
                r::types::RetracementWire::Px(px) => w::types::RetracementWire::Px(w::types::Text(px.0.0.clone())),
            },
            activation_px: a.activation_px.as_ref().map(text),
        }),
        A::CDeposit2(a) => w::Action::CDeposit2(p::CDepositAction2 { wei: units(&a.wei) }),
        A::NetChildVaultPositions(a) => w::Action::NetChildVaultPositions(p::NetChildVaultPositionsAction {
            child_vault_addresses: a.child_vault_addresses.iter().map(address).collect(),
            assets: w::unvalidated::UnvalidatedCollection(a.assets.0.iter().map(asset).collect()),
        }),
        A::ValidatorL1Status(a) => {
            w::Action::ValidatorL1Status(p::ValidatorL1StatusAction { v: a.v.as_ref().map(address) })
        }
        A::ValidatorSignWithdrawal(a) => w::Action::ValidatorSignWithdrawal(p::ValidatorSignWithdrawalAction {
            user: address(&a.user),
            destination: address(&a.destination),
            usd: units(&a.usd),
            nonce: nonce(&a.nonce),
            signature: signature(&a.signature),
        }),
        A::VoteEthDeposit(a) => w::Action::VoteEthDeposit(vote_eth_deposit(a)),
        A::VoteEthFinalizedWithdrawal(a) => {
            w::Action::VoteEthFinalizedWithdrawal(p::VoteEthFinalizedWithdrawalAction {
                user: address(&a.user),
                destination: address(&a.destination),
                nonce: nonce(&a.nonce),
                usd: units(&a.usd),
                eth_tx_hash: w::types::EthTxHash(hash(&a.eth_tx_hash.0)),
            })
        }
        A::SystemBole(a) => w::Action::SystemBole(p::SystemBoleAction {
            operation: bole_operation(&a.operation),
            token: nonce(&a.token),
            wei: a.wei.as_ref().map(nonce),
        }),
        A::SystemSpotSend(a) => w::Action::SystemSpotSend(p::SystemSpotSendAction {
            destination: address(&a.destination),
            token: nonce(&a.token),
            wei: units(&a.wei),
        }),
        A::DeployerSendToEvmForFrozenUser(a) => {
            w::Action::DeployerSendToEvmForFrozenUser(p::DeployerSendToEvmForFrozenUserAction {
                frozen_user: address(&a.frozen_user),
                token: nonce(&a.token),
            })
        }
        A::SystemUsdClassTransfer(a) => w::Action::SystemUsdClassTransfer(p::SystemUsdClassTransferAction {
            ntl: units(&a.ntl),
            to_perp: a.to_perp,
        }),
        A::SystemApproveBuilderFee(a) => w::Action::SystemApproveBuilderFee(p::SystemApproveBuilderFeeAction {
            max_fee_rate: units(&a.max_fee_rate),
            builder: address(&a.builder),
        }),
        A::SystemSendAsset(a) => w::Action::SystemSendAsset(p::SystemSendAssetAction {
            destination: address(&a.destination),
            from_sub_account: a.from_sub_account.as_ref().map(address),
            source_dex_or_spot: a.source_dex_or_spot.as_ref().map(index),
            destination_dex_or_spot: a.destination_dex_or_spot.as_ref().map(index),
            token: w::types::TokenIndex(a.token.0 as u64),
            wei: units(&a.wei),
        }),
        A::L1ValidatorVoteBridgeDeposit(a) => {
            w::Action::L1ValidatorVoteBridgeDeposit(p::L1ValidatorVoteBridgeDepositAction {
                action: vote_eth_deposit(&a.action),
            })
        }
        A::VoteL1Hash(a) => w::Action::VoteL1Hash(p::VoteL1HashAction {
            height: units(&a.height),
            l1_hash: hash(&a.l1_hash),
            signature: signature(&a.signature),
        }),
        A::VoteAbciDigest(a) => w::Action::VoteAbciDigest(p::VoteAbciDigestAction {
            height: units(&a.height),
            abci_digest: hash(&a.abci_digest),
            signature: signature(&a.signature),
        }),
        A::ActivateOutcomeDeployer(a) => w::Action::ActivateOutcomeDeployer(match a {
            r::user::ActivateOutcomeDeployerAction::Activate { venue_name } => {
                w::user::ActivateOutcomeDeployerAction::Activate {
                    venue_name: w::unvalidated::UnvalidatedString(w::unvalidated::UnvalidatedCollection(
                        venue_name.0.0.clone(),
                    )),
                }
            }
            r::user::ActivateOutcomeDeployerAction::Deactivate => {
                w::user::ActivateOutcomeDeployerAction::Deactivate
            }
        }),
        A::ForceIncreaseEpoch(a) => w::Action::ForceIncreaseEpoch(p::ForceIncreaseEpochAction {
            validators_and_signatures: w::unvalidated::UnvalidatedCollection(l1_map(
                &a.validators_and_signatures.0,
                hash,
                signature,
            )),
            new_active_epoch: w::types::Epoch(a.new_active_epoch.0),
            nonce: nonce(&a.nonce),
        }),
        A::Liquidate(a) => w::Action::Liquidate(p::LiquidateAction {
            user: address(&a.user),
            default_liquidator: address(&a.default_liquidator),
            request: match &a.request {
                r::types::LiquidateRequest::Cross { liquidator_to_assets } => w::types::LiquidateRequest::Cross {
                    liquidator_to_assets: liquidator_to_assets
                        .as_ref()
                        .map(|m| l1_map(m, address, |set| set.iter().map(asset).collect())),
                },
                r::types::LiquidateRequest::Isolated { asset: a } => {
                    w::types::LiquidateRequest::Isolated { asset: asset(a) }
                }
            },
        }),
        A::RegisterValidator(a) => w::Action::RegisterValidator(p::RegisterValidatorAction {
            validator: hash(&a.validator),
            signature: w::types::ValidatorSignature { R_bytes: a.signature.R_bytes, s_bytes: a.signature.s_bytes },
            cold_user: address(&a.cold_user),
            cold_user_signature: signature(&a.cold_user_signature),
            nonce: nonce(&a.nonce),
        }),
        A::CValidator(a) => w::Action::CValidator(c_validator(a)),
        A::ValidatorL1UpdateReferenceOracle(a) => {
            w::Action::ValidatorL1UpdateReferenceOracle(p::ValidatorL1UpdateReferenceOracleAction {
                oracle_pxs: w::unvalidated::UnvalidatedCollection(l1_map(&a.oracle_pxs.0, String::clone, String::clone)),
                external_perp_pxs: w::unvalidated::UnvalidatedCollection(l1_map(
                    &a.external_perp_pxs.0,
                    String::clone,
                    String::clone,
                )),
                scalar_updates: w::types::ScalarUpdates {
                    usdt_usdc_px: a.scalar_updates.usdt_usdc_px.as_ref().map(decimal),
                    native_px: a.scalar_updates.native_px.as_ref().map(decimal),
                },
            })
        }
        A::SetGlobal(a) => w::Action::SetGlobal(p::SetGlobalAction {
            pxs: w::unvalidated::UnvalidatedCollection(
                a.pxs
                    .0
                    .iter()
                    .map(|r::payloads::SetGlobalOracleKindMap([px, mark])| {
                        p::SetGlobalOracleKindMap((px.as_ref().map(decimal), mark.as_ref().map(decimal)))
                    })
                    .collect(),
            ),
            external_perp_pxs: w::unvalidated::UnvalidatedCollection(l1_map(
                &a.external_perp_pxs.0,
                String::clone,
                String::clone,
            )),
            usdt_usdc_px: a.usdt_usdc_px.as_ref().map(decimal),
            native_px: a.native_px.as_ref().map(decimal),
        }),
        A::SignValidatorSetUpdate(a) => w::Action::SignValidatorSetUpdate(p::SignValidatorSetUpdateAction {
            validator_set: validator_set(&a.validator_set),
            signature: signature(&a.signature),
        }),
        A::VoteEthFinalizedValidatorSetUpdate(a) => w::Action::VoteEthFinalizedValidatorSetUpdate(
            p::VoteEthFinalizedValidatorSetUpdateAction { validator_set: validator_set(&a.validator_set) },
        ),
        A::CSigner(a) => w::Action::CSigner(match a {
            r::user::CSignerAction::UnjailSelf => w::user::CSignerAction::UnjailSelf,
            r::user::CSignerAction::JailSelf => w::user::CSignerAction::JailSelf,
            r::user::CSignerAction::VoteJail { signer, jail_until } => w::user::CSignerAction::VoteJail {
                signer: w::validator::CSigner(address(&signer.0)),
                jail_until: w::user::Time(jail_until.0),
            },
        }),
        A::FinalizeEvmContract(a) => w::Action::FinalizeEvmContract(w::deploy::FinalizeEvmContractAction {
            token: w::types::Index(a.token.0.0 as u64),
            input: match &a.input {
                r::deploy::FinalizeEvmContractInput::Create { nonce } => {
                    w::deploy::FinalizeEvmContractInput::Create { nonce: w::types::Epoch(nonce.0) }
                }
                r::deploy::FinalizeEvmContractInput::FirstStorageSlot => {
                    w::deploy::FinalizeEvmContractInput::FirstStorageSlot
                }
                r::deploy::FinalizeEvmContractInput::CustomStorageSlot => {
                    w::deploy::FinalizeEvmContractInput::CustomStorageSlot
                }
            },
        }),
        A::EvmRawTx(a) => w::Action::EvmRawTx(p::EvmRawTxAction {
            data: w::unvalidated::Unvalidated(w::types::EvmBytes { bytes: a.data.0.0.to_vec(), shared: 0 }),
        }),
        A::SpotDeploy(a) => w::Action::SpotDeploy(spot_deploy(a)),
        _ => return None,
    })
}

/// Copies an `L1Map` in its own form (ring or tree), so the pair order of
/// a ring is kept as read.
fn l1_map<K1, V1, K2: Ord, V2>(
    m: &r::types::L1Map<K1, V1>,
    key: impl Fn(&K1) -> K2,
    value: impl Fn(&V1) -> V2,
) -> w::types::L1Map<K2, V2> {
    match m {
        r::types::L1Map::Ring(rows) => w::types::L1Map::Ring(rows.iter().map(|(k, v)| (key(k), value(v))).collect()),
        r::types::L1Map::Tree(rows) => w::types::L1Map::Tree(rows.iter().map(|(k, v)| (key(k), value(v))).collect()),
    }
}

fn decimal(d: &r::types::DecimalString) -> w::types::DecimalString {
    w::types::DecimalString(d.0.clone())
}

fn validator_set(v: &r::types::BridgeValidatorSet) -> w::types::ValidatorSet {
    w::types::ValidatorSet {
        profiles: v
            .profiles
            .iter()
            .map(|p| w::types::ValidatorProfile {
                power: p.power,
                validator: address(&p.validator),
                signer: address(&p.signer),
            })
            .collect(),
        epoch: w::types::Epoch(v.epoch.0),
    }
}

fn unvalidated_string(s: &r::types::UnvalidatedString) -> w::unvalidated::UnvalidatedString {
    w::unvalidated::UnvalidatedString(w::unvalidated::UnvalidatedCollection(s.0.0.clone()))
}

fn node_ip(ip: &r::validator::NodeIp) -> w::validator::NodeIp {
    let r::validator::NodeIp::Ip(ip) = ip;
    w::validator::NodeIp::Ip(*ip)
}

fn c_validator(a: &r::validator::CValidatorAction) -> w::validator::CValidatorAction {
    use r::validator::CValidatorAction as R;
    use w::unvalidated::Unvalidated as U;
    use w::validator::CValidatorAction as W;
    let signer = |s: &r::validator::CSigner| w::validator::CSigner(address(&s.0));
    match a {
        R::Register { profile, unjailed, initial_wei } => W::Register {
            profile: U(w::validator::CValidatorProfile {
                node_ip: node_ip(&profile.0.node_ip),
                name: unvalidated_string(&profile.0.name),
                description: unvalidated_string(&profile.0.description),
                delegations_disabled: profile.0.delegations_disabled,
                commission_bps: profile.0.commission_bps,
                signer: signer(&profile.0.signer),
            }),
            unjailed: *unjailed,
            initial_wei: U(initial_wei.0),
        },
        R::ChangeProfile { node_ip: ip, name, description, unjailed, disable_delegations, commission_bps, signer: s } => {
            W::ChangeProfile {
                node_ip: ip.as_ref().map(node_ip),
                name: name.as_ref().map(unvalidated_string),
                description: description.as_ref().map(unvalidated_string),
                unjailed: *unjailed,
                disable_delegations: *disable_delegations,
                commission_bps: commission_bps.as_ref().map(|c| U(c.0)),
                signer: s.as_ref().map(signer),
            }
        }
        R::Unregister => W::Unregister,
    }
}

fn spot_deploy(a: &r::deploy::SpotDeployAction) -> w::deploy::SpotDeployAction {
    use r::deploy::SpotDeployAction as R;
    use w::deploy::SpotDeployAction as W;
    use w::unvalidated::Unvalidated as U;
    let token = |t: &r::unvalidated::Unvalidated<r::vote_global::Token>| U(w::vote_global::Token(t.0.0 as u64));
    let spec = |s: &r::deploy::TokenSpec| w::deploy::TokenSpec {
        name: w::vote_global::TokenName(s.name.0.clone()),
        sz_decimals: s.sz_decimals,
        wei_decimals: s.wei_decimals,
    };
    let list = |v: &r::unvalidated::UnvalidatedVec<r::types::UnvalidatedString>| {
        w::unvalidated::UnvalidatedVec(w::unvalidated::UnvalidatedCollection(v.0.0.iter().map(unvalidated_string).collect()))
    };
    let pairs = |v: &r::unvalidated::UnvalidatedVec<(r::vote_global::User, r::types::UnvalidatedString)>| {
        w::unvalidated::UnvalidatedVec(w::unvalidated::UnvalidatedCollection(
            v.0.0.iter().map(|(u, s)| (user(u), unvalidated_string(s))).collect(),
        ))
    };
    let decimal_u = |d: &r::unvalidated::Unvalidated<r::types::DecimalString>| U(decimal(&d.0));
    match a {
        R::RegisterToken(s) => W::RegisterToken(spec(&s.0)),
        R::RegisterToken2 { spec: s, max_gas, full_name } => W::RegisterToken2 {
            spec: U(spec(s)),
            max_gas: U(max_gas.0),
            full_name: full_name.as_ref().map(unvalidated_string),
        },
        R::UserGenesis { token: t, user_and_wei, existing_token_and_wei, blacklist_users } => W::UserGenesis {
            token: token(t),
            user_and_wei: pairs(user_and_wei),
            existing_token_and_wei: w::unvalidated::UnvalidatedVec(w::unvalidated::UnvalidatedCollection(
                existing_token_and_wei.0.0.iter().map(|(t, s)| (token(t), unvalidated_string(s))).collect(),
            )),
            blacklist_users: blacklist_users.as_ref().map(|v| {
                w::unvalidated::UnvalidatedVec(w::unvalidated::UnvalidatedCollection(
                    v.0.0.iter().map(|(u, b)| (user(u), *b)).collect(),
                ))
            }),
        },
        R::Genesis { token: t, max_supply, no_hyperliquidity } => W::Genesis {
            token: token(t),
            max_supply: unvalidated_string(max_supply),
            no_hyperliquidity: *no_hyperliquidity,
        },
        R::RegisterSpot { tokens } => W::RegisterSpot {
            tokens: w::outcome::SideMap((token(&tokens.0.0), token(&tokens.0.1))),
        },
        R::RegisterHyperliquidity { spot, start_px, order_sz, n_orders, n_seeded_levels } => W::RegisterHyperliquidity {
            spot: U(spot.0),
            start_px: decimal_u(start_px),
            order_sz: decimal_u(order_sz),
            n_orders: U(n_orders.0),
            n_seeded_levels: n_seeded_levels.as_ref().map(|n| U(n.0)),
        },
        R::RequestEvmContract { token: t, address: a, evm_extra_wei_decimals } => W::RequestEvmContract {
            token: token(t),
            address: address(a),
            evm_extra_wei_decimals: *evm_extra_wei_decimals,
        },
        R::SetFullName { token: t, full_name } => {
            W::SetFullName { token: token(t), full_name: unvalidated_string(full_name) }
        }
        R::SetTokenAnnotation { token: t, annotation } => W::SetTokenAnnotation {
            token: token(t),
            annotation: w::deploy::UnvalidatedAnnotation {
                category: unvalidated_string(&annotation.category),
                description: unvalidated_string(&annotation.description),
                display_name: annotation.display_name.as_ref().map(unvalidated_string),
                keywords: list(&annotation.keywords),
            },
        },
        R::SetDeployerTradingFeeShare { token: t, share } => {
            W::SetDeployerTradingFeeShare { token: token(t), share: unvalidated_string(share) }
        }
        R::SetDeployerLabel { label } => W::SetDeployerLabel { label: unvalidated_string(label) },
        R::EnableFreezePrivilege { token: t } => W::EnableFreezePrivilege { token: token(t) },
        R::FreezeUser { token: t, user: u, freeze } => W::FreezeUser { token: token(t), user: user(u), freeze: *freeze },
        R::RevokeFreezePrivilege { token: t } => W::RevokeFreezePrivilege { token: token(t) },
        R::EnableQuoteToken { token: t } => W::EnableQuoteToken { token: token(t) },
        R::DisableQuoteToken { token: t } => W::DisableQuoteToken { token: token(t) },
    }
}

fn bole_operation(o: &r::types::BoleOperation) -> w::types::BoleOperation {
    match o {
        r::types::BoleOperation::Borrow => w::types::BoleOperation::Borrow,
        r::types::BoleOperation::Supply => w::types::BoleOperation::Supply,
        r::types::BoleOperation::Repay => w::types::BoleOperation::Repay,
        r::types::BoleOperation::Withdraw => w::types::BoleOperation::Withdraw,
    }
}

fn index(i: &r::types::Index) -> w::types::Index {
    w::types::Index(i.0)
}

fn hash(h: &r::types::Hash) -> w::types::Hash {
    w::types::Hash(h.0.0)
}

fn signature(s: &r::types::Signature) -> w::types::Signature {
    w::types::Signature { r: w::types::U256(s.r.0.0), s: w::types::U256(s.s.0.0), v: s.v }
}

fn vote_eth_deposit(a: &r::payloads::VoteEthDepositAction) -> w::payloads::VoteEthDepositAction {
    use r::types::EthEventKind as R;
    use w::types::EthEventKind as W;
    w::payloads::VoteEthDepositAction {
        user: address(&a.user),
        usd: units(&a.usd),
        eth_id: w::types::EthEventId {
            b: a.eth_id.b,
            t: a.eth_id.t,
            e: match a.eth_id.e {
                R::Deposit => W::Deposit,
                R::InvalidatedWithdrawal => W::InvalidatedWithdrawal,
                R::RequestedWithdrawal => W::RequestedWithdrawal,
                R::FinalizedWithdrawal => W::FinalizedWithdrawal,
                R::FinalizedValidatorSetUpdate => W::FinalizedValidatorSetUpdate,
                R::RequestedValidatorSetUpdateEvent => W::RequestedValidatorSetUpdateEvent,
            },
            i: a.eth_id.i,
            h: w::types::Hash(a.eth_id.h.0),
        },
    }
}

fn units(u: &r::types::Units) -> w::types::Units {
    w::types::Units(u.0)
}

fn nonce(n: &r::types::Nonce) -> w::types::Nonce {
    w::types::Nonce(n.0)
}

fn abstraction(a: &r::types::Abstraction) -> w::types::Abstraction {
    use r::types::Abstraction as R;
    use w::types::Abstraction as W;
    match a {
        R::E => W::E,
        R::I => W::I,
        R::Z => W::Z,
        R::UnifiedAccount => W::UnifiedAccount,
        R::PortfolioMargin => W::PortfolioMargin,
    }
}

fn user_outcome(a: &r::user::UserOutcomeAction) -> w::user::UserOutcomeAction {
    use r::user::UserOutcomeAction as R;
    use w::unvalidated::Unvalidated as U;
    use w::user::UserOutcomeAction as W;
    let outcome = |o: &r::types::Unvalidated<r::user::Outcome>| U(w::user::Outcome(o.0.0));
    let question = |q: &r::types::Unvalidated<r::user::Question>| U(w::user::Question(q.0.0));
    let amount = |d: &r::types::Unvalidated<r::types::DecimalString>| U(w::types::DecimalString(d.0.0.clone()));
    match a {
        R::SplitOutcome { outcome: o, amount: d } => W::SplitOutcome { outcome: outcome(o), amount: amount(d) },
        R::MergeOutcome { outcome: o, amount: d } => {
            W::MergeOutcome { outcome: outcome(o), amount: d.as_ref().map(amount) }
        }
        R::MergeQuestion { question: q, amount: d } => {
            W::MergeQuestion { question: question(q), amount: d.as_ref().map(amount) }
        }
        R::NegateOutcome { question: q, outcome: o, amount: d } => {
            W::NegateOutcome { question: question(q), outcome: outcome(o), amount: amount(d) }
        }
    }
}

fn text(s: &r::types::UnvalidatedString) -> w::types::Text {
    w::types::Text(s.0.0.clone())
}

fn asset(a: &r::types::Asset) -> w::types::Asset {
    w::types::Asset(a.0)
}

fn cloid(c: &r::types::Cloid) -> w::types::Cloid {
    w::types::Cloid(c.0.0)
}

fn address(a: &r::types::Address) -> w::types::Address {
    w::types::Address(w::types::H160(a.0.0))
}

fn user(u: &r::vote_global::User) -> w::vote_global::User {
    w::vote_global::User(address(&u.0))
}

fn order_id(o: &r::types::OidOrCloid) -> w::types::OrderId {
    match o {
        r::types::OidOrCloid::Oid(oid) => w::types::OrderId::Oid(w::types::Oid(oid.0)),
        r::types::OidOrCloid::Cloid(c) => w::types::OrderId::Cloid(cloid(c)),
    }
}

fn modify_wire(m: &r::types::ModifyWire) -> w::types::ModifyWire {
    w::types::ModifyWire { oid: order_id(&m.oid), order: order(&m.order) }
}

fn order(o: &r::types::Order) -> w::types::Order {
    w::types::Order {
        asset: o.asset,
        is_buy: o.is_buy,
        limit_px: o.limit_px,
        sz: o.sz,
        reduce_only: o.reduce_only,
        order_type: match &o.order_type {
            r::types::OrderTypeWire::Limit { tif: t } => w::types::OrderTypeWire::Limit { tif: tif(*t) },
            r::types::OrderTypeWire::Trigger(t) => w::types::OrderTypeWire::Trigger(w::types::Trigger {
                is_market: t.is_market,
                trigger_px: t.trigger_px,
                tpsl: match t.tpsl {
                    r::types::Tpsl::Tp => w::types::Tpsl::Tp,
                    r::types::Tpsl::Sl => w::types::Tpsl::Sl,
                },
            }),
        },
        cloid: o.cloid.as_ref().map(cloid),
    }
}

fn tif(t: r::types::Tif) -> w::types::Tif {
    match t {
        r::types::Tif::Alo => w::types::Tif::Alo,
        r::types::Tif::Ioc => w::types::Tif::Ioc,
        r::types::Tif::Gtc => w::types::Tif::Gtc,
        r::types::Tif::FrontendMarket => w::types::Tif::FrontendMarket,
        r::types::Tif::LiquidationMarket => w::types::Tif::LiquidationMarket,
    }
}

fn grouping(g: &r::types::GroupingSerde) -> w::types::GroupingSerde {
    match g {
        r::types::GroupingSerde::Na => w::types::GroupingSerde::Na,
        r::types::GroupingSerde::NormalTpsl => w::types::GroupingSerde::NormalTpsl,
        r::types::GroupingSerde::PositionTpsl => w::types::GroupingSerde::PositionTpsl,
        r::types::GroupingSerde::P(rate) => w::types::GroupingSerde::P(w::types::PriorityRate(rate.0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use action_wire::eip712::ChainSelector;
    use action_wire::rmp_signable;

    const NAMED: &str = include_str!("../../../research/work-items/RE-005-node115-action-named-wire/named.tsv");

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    /// The target's body as JSON, keys in their MessagePack order. Byte
    /// strings become 0x-prefixed hex text.
    fn json_of(wire: &[u8]) -> String {
        let mut out = String::new();
        let rest = value(wire, &mut out);
        assert!(rest.is_empty(), "trailing bytes");
        out
    }

    fn value<'a>(input: &'a [u8], out: &mut String) -> &'a [u8] {
        let be = |b: &[u8]| b.iter().fold(0u64, |n, &x| n << 8 | u64::from(x));
        let (head, rest) = input.split_first().unwrap();
        let text = |len: usize, rest: &'a [u8], out: &mut String| {
            out.push_str(&serde_json::to_string(std::str::from_utf8(&rest[..len]).unwrap()).unwrap());
            &rest[len..]
        };
        let items = |n: usize, map: bool, mut rest: &'a [u8], out: &mut String| {
            out.push(if map { '{' } else { '[' });
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                }
                rest = value(rest, out);
                if map {
                    out.push(':');
                    rest = value(rest, out);
                }
            }
            out.push(if map { '}' } else { ']' });
            rest
        };
        match *head {
            b @ 0x00..=0x7f => {
                out.push_str(&b.to_string());
                rest
            }
            b @ 0x80..=0x8f => items(usize::from(b & 0x0f), true, rest, out),
            b @ 0x90..=0x9f => items(usize::from(b & 0x0f), false, rest, out),
            b @ 0xa0..=0xbf => text(usize::from(b & 0x1f), rest, out),
            0xc0 => {
                out.push_str("null");
                rest
            }
            0xc2 | 0xc3 => {
                out.push_str(if *head == 0xc3 { "true" } else { "false" });
                rest
            }
            0xc4 => {
                let len = usize::from(rest[0]);
                out.push_str(&format!("\"0x{}\"", hex(&rest[1..1 + len])));
                &rest[1 + len..]
            }
            b @ 0xcc..=0xcf => {
                let len = 1 << (b - 0xcc);
                out.push_str(&be(&rest[..len]).to_string());
                &rest[len..]
            }
            b @ 0xd0..=0xd3 => {
                let len = 1 << (b - 0xd0);
                let shift = 64 - 8 * len as u32;
                out.push_str(&(((be(&rest[..len]) << shift) as i64) >> shift).to_string());
                &rest[len..]
            }
            0xd9 => text(usize::from(rest[0]), &rest[1..], out),
            0xda => text(be(&rest[..2]) as usize, &rest[2..], out),
            0xdc => items(be(&rest[..2]) as usize, false, &rest[2..], out),
            0xde => items(be(&rest[..2]) as usize, true, &rest[2..], out),
            b @ 0xe0..=0xff => {
                out.push_str(&(b as i8).to_string());
                rest
            }
            b => panic!("marker {b:#x}"),
        }
    }

    fn read(json: &str) -> r::Action {
        serde_json::from_str(json).unwrap_or_else(|e| panic!("{json}: {e}"))
    }

    /// Rows whose zero-filled probe the reader refuses: a zero leverage is
    /// not a `NonZeroU32`. They are checked with a one-field change below.
    const REFUSED_PROBES: [usize; 1] = [39];

    #[test]
    fn covered_bodies_and_digests_equal_the_target_rows() {
        let mut rows = 0;
        for line in NAMED.lines().skip(1) {
            let cols: Vec<&str> = line.split('\t').collect();
            let index: usize = cols[0].parse().unwrap();
            let wire = unhex(cols[4]);
            let json = json_of(&wire);
            if !COVERED.contains(&index) {
                // Every other L1 payload stays unsigned, whatever its probe.
                if let Ok(action) = serde_json::from_str::<r::Action>(&json) {
                    assert_eq!(encode(&action), None, "index {index}");
                }
                continue;
            }
            if REFUSED_PROBES.contains(&index) {
                assert!(serde_json::from_str::<r::Action>(&json).is_err(), "{json}");
                continue;
            }
            assert_eq!(crate::send_signed::action_index(&json), Some(index), "{json}");
            let body = encode(&read(&json)).unwrap();
            assert_eq!(hex(&body), cols[4], "index {index}: {json}");
            let (chain, vault, expiry) = match cols[2] {
                "0" => (ChainSelector::Local, None, None),
                "3" => (ChainSelector::Mainnet, Some([3u8; 20]), Some(123)),
                case => panic!("case {case}"),
            };
            let digest = rmp_signable::signing_digest(chain, &body, 0x0123456789abcdef, vault, expiry);
            assert_eq!(hex(&digest), cols[5], "index {index} case {}", cols[2]);
            rows += 1;
        }
        // 63 covered indices with a readable probe, cases 0 and 3 each.
        assert_eq!(rows, 126);
    }

    #[test]
    fn a_nonzero_leverage_keeps_the_target_layout() {
        let line = NAMED.lines().find(|l| l.starts_with("39\t0x")).unwrap();
        let wire = unhex(line.split('\t').nth(4).unwrap());
        // The probe ends with `leverage: 0` (`a8 "leverage" 00`).
        assert_eq!(&wire[wire.len() - 10..], b"\xa8leverage\x00");
        let json = json_of(&wire).replace("\"leverage\":0", "\"leverage\":7");
        let body = encode(&read(&json)).unwrap();
        let mut expected = wire.clone();
        *expected.last_mut().unwrap() = 7;
        assert_eq!(body, expected);
    }

    /// The probes fill every bool with `false`, so a swap of two bool
    /// fields would still match them. Setting one at a time to `true` must
    /// change only its own `c2` byte of the target row to `c3`.
    #[test]
    fn each_bool_of_a_covered_row_is_its_own_field() {
        let mut flips = 0;
        for line in NAMED.lines().skip(1) {
            let cols: Vec<&str> = line.split('\t').collect();
            let index: usize = cols[0].parse().unwrap();
            if cols[2] != "0" || !COVERED.contains(&index) || REFUSED_PROBES.contains(&index) {
                continue;
            }
            let wire = unhex(cols[4]);
            let json = json_of(&wire);
            for (at, _) in json.match_indices(":false") {
                let flipped = format!("{}:true{}", &json[..at], &json[at + 6..]);
                let body = encode(&read(&flipped)).unwrap();
                assert_eq!(body.len(), wire.len(), "{flipped}");
                let diffs: Vec<usize> = (0..wire.len()).filter(|&i| body[i] != wire[i]).collect();
                assert_eq!(diffs.len(), 1, "{flipped}");
                assert_eq!((wire[diffs[0]], body[diffs[0]]), (0xc2, 0xc3), "{flipped}");
                flips += 1;
            }
        }
        assert_eq!(flips, FALSE_FIELDS);
    }

    /// `false` fields in the case-0 probes of the covered indices.
    const FALSE_FIELDS: usize = 21;

    /// The probes fill addresses, hashes and 256-bit integers with zeros, so
    /// a swap of two such fields would still match them. Setting one at a
    /// time to a non-zero value must change only its own text in the target
    /// row: `d9 2a "0x00.."` (address), `d9 42 "0x00.."` (hash) or
    /// `a3 "0x0"` (minimal-hex `U256`).
    #[test]
    fn each_zero_hex_field_of_a_covered_row_is_its_own_field() {
        fn nth(haystack: &[u8], needle: &[u8], n: usize) -> usize {
            (0..=haystack.len() - needle.len()).filter(|&i| haystack[i..].starts_with(needle)).nth(n).unwrap()
        }
        let forms = [
            (format!("0x{}", "0".repeat(40)), format!("0x{}", "1".repeat(40)), 0xd9u8, 42u8),
            (format!("0x{}", "0".repeat(64)), format!("0x{}", "2".repeat(64)), 0xd9, 66),
            ("0x0".to_string(), "0x1f".to_string(), 0xa3, 0),
        ];
        let mut changes = [0usize; 3];
        for line in NAMED.lines().skip(1) {
            let cols: Vec<&str> = line.split('\t').collect();
            let index: usize = cols[0].parse().unwrap();
            if cols[2] != "0" || !COVERED.contains(&index) || REFUSED_PROBES.contains(&index) {
                continue;
            }
            let wire = unhex(cols[4]);
            let json = json_of(&wire);
            for (form, (zero, other, marker, len)) in forms.iter().enumerate() {
                let quoted = format!("\"{zero}\"");
                for (n, (at, _)) in json.match_indices(&quoted).enumerate() {
                    let changed = format!("{}\"{other}\"{}", &json[..at], &json[at + quoted.len()..]);
                    let body = encode(&read(&changed)).unwrap();
                    let mut old = vec![*marker];
                    if *len > 0 {
                        old.push(*len);
                    }
                    old.extend_from_slice(zero.as_bytes());
                    let at = nth(&wire, &old, n);
                    let mut new = if *len > 0 { vec![*marker, *len] } else { vec![0xa0 | other.len() as u8] };
                    new.extend_from_slice(other.as_bytes());
                    let expected = [&wire[..at], &new[..], &wire[at + old.len()..]].concat();
                    assert_eq!(hex(&body), hex(&expected), "index {index}: {changed}");
                    changes[form] += 1;
                }
            }
        }
        assert_eq!(changes, ZERO_HEX_FIELDS);
    }

    /// Zero addresses, hashes and `U256` values in the case-0 probes of the
    /// covered indices.
    const ZERO_HEX_FIELDS: [usize; 3] = [21, 6, 10];
    #[test]
    fn user_json_takes_the_target_field_order_and_forms() {
        // Keys in another order, long aliases, decimal strings and an
        // omitted `f` give the same body as the target's short form.
        let long = r#"{"type":"order","grouping":"na","orders":[{"orderType":{"limit":{"tif":"Gtc"}},"reduceOnly":false,"sz":"1.5","limitPx":"20.10","isBuy":true,"asset":3}]}"#;
        let short = r#"{"type":"order","orders":[{"a":3,"b":true,"p":"20.1","s":"1.5","r":false,"t":{"limit":{"tif":"Gtc"}}}],"grouping":"na"}"#;
        let body = encode(&read(long)).unwrap();
        assert_eq!(body, encode(&read(short)).unwrap());
        assert_eq!(json_of(&body), short);
        let cancel = encode(&read(r#"{"type":"cancel","cancels":[{"asset":1,"oid":2}],"f":false}"#)).unwrap();
        assert_eq!(json_of(&cancel), r#"{"type":"cancel","cancels":[{"a":1,"o":2}]}"#);
        let forced = encode(&read(r#"{"type":"cancel","cancels":[],"f":true}"#)).unwrap();
        assert_eq!(json_of(&forced), r#"{"type":"cancel","cancels":[],"f":true}"#);
        let scheduled = encode(&read(r#"{"type":"scheduleCancel","time":1700000000000}"#)).unwrap();
        assert_eq!(json_of(&scheduled), r#"{"type":"scheduleCancel","time":1700000000000}"#);
    }

    /// The probes leave every map, set and list of the wave-4 payloads
    /// empty and pick one variant of each enum. These bodies fill them, so a
    /// dropped, reordered or swapped element shows. The expected forms are
    /// the writer crate's (pairs as 2-arrays, profiles as
    /// `power-validator-signer`), not target rows.
    #[test]
    fn filled_wave4_collections_keep_their_contents() {
        let (a1, a2, h) = (format!("0x{}", "1".repeat(40)), format!("0x{}", "2".repeat(40)), format!("0x{}", "3".repeat(64)));
        let profile = format!("7-{a1}-{a2}");
        let (rb, sb) = (format!("[{}]", ["1"; 32].join(",")), format!("[{}]", ["2"; 32].join(",")));
        let cases = [
            (
                format!(r#"{{"type":"ForceIncreaseEpochAction","validatorsAndSignatures":[["{h}",{{"r":"0x05","s":"0x0006","v":27}}]],"newActiveEpoch":4,"nonce":9}}"#),
                format!(r#"{{"type":"ForceIncreaseEpochAction","validatorsAndSignatures":[["{h}",{{"r":"0x5","s":"0x6","v":27}}]],"newActiveEpoch":4,"nonce":9}}"#),
            ),
            (
                format!(r#"{{"type":"liquidate","user":"{a1}","defaultLiquidator":"{a2}","request":{{"Cross":{{"liquidator_to_assets":[["{a2}",[3,1]]]}}}}}}"#),
                format!(r#"{{"type":"liquidate","user":"{a1}","defaultLiquidator":"{a2}","request":{{"Cross":{{"liquidator_to_assets":[["{a2}",[1,3]]]}}}}}}"#),
            ),
            (
                format!(r#"{{"type":"liquidate","user":"{a1}","defaultLiquidator":"{a2}","request":{{"Isolated":{{"asset":5}}}}}}"#),
                format!(r#"{{"type":"liquidate","user":"{a1}","defaultLiquidator":"{a2}","request":{{"Isolated":{{"asset":5}}}}}}"#),
            ),
            (
                format!(r#"{{"type":"VoteEthFinalizedValidatorSetUpdateAction","validatorSet":{{"profiles":["{profile}"],"epoch":2}}}}"#),
                format!(r#"{{"type":"VoteEthFinalizedValidatorSetUpdateAction","validatorSet":{{"profiles":["{profile}"],"epoch":2}}}}"#),
            ),
            (
                r#"{"type":"SetGlobalAction","pxs":[["1.5",null],[null,"2"]],"externalPerpPxs":[["BTC","3"]],"usdtUsdcPx":"1","nativePx":null}"#.to_string(),
                r#"{"type":"SetGlobalAction","pxs":[["1.5",null],[null,"2"]],"externalPerpPxs":[["BTC","3"]],"usdtUsdcPx":"1","nativePx":null}"#.to_string(),
            ),
            (
                r#"{"type":"validatorL1UpdateReferenceOracle","oraclePxs":[["A","1"],["B","2"]],"externalPerpPxs":[],"scalarUpdates":{"usdtUsdcPx":null,"nativePx":"4"}}"#.to_string(),
                r#"{"type":"validatorL1UpdateReferenceOracle","oraclePxs":[["A","1"],["B","2"]],"externalPerpPxs":[],"scalarUpdates":{"usdtUsdcPx":null,"nativePx":"4"}}"#.to_string(),
            ),
            (
                format!(r#"{{"type":"CSignerAction","voteJail":{{"signer":"{a1}","jail_until":"2026-01-02T03:04:05"}}}}"#),
                format!(r#"{{"type":"CSignerAction","voteJail":{{"signer":"{a1}","jail_until":"2026-01-02T03:04:05"}}}}"#),
            ),
            (
                r#"{"type":"CSignerAction","jailSelf":null}"#.to_string(),
                r#"{"type":"CSignerAction","jailSelf":null}"#.to_string(),
            ),
            (
                r#"{"type":"finalizeEvmContract","token":4,"input":"firstStorageSlot"}"#.to_string(),
                r#"{"type":"finalizeEvmContract","token":4,"input":"firstStorageSlot"}"#.to_string(),
            ),
            (
                format!(r#"{{"type":"CValidatorAction","changeProfile":{{"node_ip":{{"Ip":"1.2.3.4"}},"name":"n","description":null,"unjailed":true,"disable_delegations":false,"commission_bps":5,"signer":"{a2}"}}}}"#),
                format!(r#"{{"type":"CValidatorAction","changeProfile":{{"node_ip":{{"Ip":"1.2.3.4"}},"name":"n","description":null,"unjailed":true,"disable_delegations":false,"commission_bps":5,"signer":"{a2}"}}}}"#),
            ),
            (
                format!(r#"{{"type":"RegisterValidatorAction","validator":"{h}","signature":{{"R_bytes":{rb},"s_bytes":{sb}}},"coldUser":"{a1}","coldUserSignature":{{"r":"0x05","s":"0x06","v":28}},"nonce":3}}"#),
                format!(r#"{{"type":"RegisterValidatorAction","validator":"{h}","signature":{{"R_bytes":{rb},"s_bytes":{sb}}},"coldUser":"{a1}","coldUserSignature":{{"r":"0x5","s":"0x6","v":28}},"nonce":3}}"#),
            ),
            (
                r#"{"type":"CValidatorAction","unregister":null}"#.to_string(),
                r#"{"type":"CValidatorAction","unregister":null}"#.to_string(),
            ),
        ];
        // `r`/`s` use even-length hex: the #115 reader drops an odd-length
        // value to zero (RE-010-alt-action-deserializers, 5eedfa6c95), and
        // the writer prints minimal hex.
        for (input, expected) in &cases {
            let body = encode(&read(input)).unwrap_or_else(|| panic!("{input}"));
            assert_eq!(json_of(&body), *expected, "{input}");
        }
    }

    /// Wave 5 (RE-012-i11358-send-signed-l1-bodies-wave5): the target rows
    /// only hold `setTokenAnnotation` with empty strings and an empty
    /// `evmRawTx`. The other 15 `spotDeploy` variants and filled values
    /// are checked here against the writer crate's forms (optional fields
    /// that it skips when absent, `bool` defaults skipped when false, pairs
    /// as 2-arrays, raw bytes), not against target rows.
    #[test]
    fn filled_wave5_spot_deploys_keep_the_writer_forms() {
        let a1 = format!("0x{}", "1".repeat(40));
        let cases = [
            (r#"{"type":"evmRawTx","data":"0x0102ff"}"#.to_string(), r#"{"type":"evmRawTx","data":"0x0102ff"}"#.to_string()),
            (
                r#"{"type":"spotDeploy","registerToken":{"name":"TK","szDecimals":2,"weiDecimals":8}}"#.to_string(),
                r#"{"type":"spotDeploy","registerToken":{"name":"TK","szDecimals":2,"weiDecimals":8}}"#.to_string(),
            ),
            (
                r#"{"type":"spotDeploy","registerToken2":{"spec":{"name":"TK","szDecimals":2,"weiDecimals":8},"maxGas":7}}"#.to_string(),
                r#"{"type":"spotDeploy","registerToken2":{"spec":{"name":"TK","szDecimals":2,"weiDecimals":8},"maxGas":7}}"#.to_string(),
            ),
            (
                r#"{"type":"spotDeploy","registerToken2":{"spec":{"name":"TK","szDecimals":2,"weiDecimals":8},"maxGas":7,"fullName":"Token"}}"#.to_string(),
                r#"{"type":"spotDeploy","registerToken2":{"spec":{"name":"TK","szDecimals":2,"weiDecimals":8},"maxGas":7,"fullName":"Token"}}"#.to_string(),
            ),
            (
                format!(r#"{{"type":"spotDeploy","userGenesis":{{"token":3,"userAndWei":[["{a1}","10"]],"existingTokenAndWei":[[1,"5"]]}}}}"#),
                format!(r#"{{"type":"spotDeploy","userGenesis":{{"token":3,"userAndWei":[["{a1}","10"]],"existingTokenAndWei":[[1,"5"]]}}}}"#),
            ),
            (
                format!(r#"{{"type":"spotDeploy","userGenesis":{{"token":3,"userAndWei":[],"existingTokenAndWei":[],"blacklistUsers":[["{a1}",true]]}}}}"#),
                format!(r#"{{"type":"spotDeploy","userGenesis":{{"token":3,"userAndWei":[],"existingTokenAndWei":[],"blacklistUsers":[["{a1}",true]]}}}}"#),
            ),
            (
                r#"{"type":"spotDeploy","genesis":{"token":3,"maxSupply":"100","noHyperliquidity":false}}"#.to_string(),
                r#"{"type":"spotDeploy","genesis":{"token":3,"maxSupply":"100"}}"#.to_string(),
            ),
            (
                r#"{"type":"spotDeploy","genesis":{"token":3,"maxSupply":"100","noHyperliquidity":true}}"#.to_string(),
                r#"{"type":"spotDeploy","genesis":{"token":3,"maxSupply":"100","noHyperliquidity":true}}"#.to_string(),
            ),
            (
                r#"{"type":"spotDeploy","registerSpot":{"tokens":[4,0]}}"#.to_string(),
                r#"{"type":"spotDeploy","registerSpot":{"tokens":[4,0]}}"#.to_string(),
            ),
            (
                r#"{"type":"spotDeploy","registerHyperliquidity":{"spot":2,"startPx":"1.5","orderSz":"3","nOrders":4}}"#.to_string(),
                r#"{"type":"spotDeploy","registerHyperliquidity":{"spot":2,"startPx":"1.5","orderSz":"3","nOrders":4}}"#.to_string(),
            ),
            (
                r#"{"type":"spotDeploy","registerHyperliquidity":{"spot":2,"startPx":"1.5","orderSz":"3","nOrders":4,"nSeededLevels":1}}"#.to_string(),
                r#"{"type":"spotDeploy","registerHyperliquidity":{"spot":2,"startPx":"1.5","orderSz":"3","nOrders":4,"nSeededLevels":1}}"#.to_string(),
            ),
            (
                format!(r#"{{"type":"spotDeploy","requestEvmContract":{{"token":3,"address":"{a1}","evmExtraWeiDecimals":-2}}}}"#),
                format!(r#"{{"type":"spotDeploy","requestEvmContract":{{"token":3,"address":"{a1}","evmExtraWeiDecimals":-2}}}}"#),
            ),
            (
                r#"{"type":"spotDeploy","setFullName":{"token":3,"fullName":"Token"}}"#.to_string(),
                r#"{"type":"spotDeploy","setFullName":{"token":3,"fullName":"Token"}}"#.to_string(),
            ),
            (
                r#"{"type":"spotDeploy","setTokenAnnotation":{"token":3,"annotation":{"category":"c","description":"d","displayName":null,"keywords":["k","l"]}}}"#.to_string(),
                r#"{"type":"spotDeploy","setTokenAnnotation":{"token":3,"annotation":{"category":"c","description":"d","displayName":null,"keywords":["k","l"]}}}"#.to_string(),
            ),
            (
                r#"{"type":"spotDeploy","setDeployerTradingFeeShare":{"token":3,"share":"50%"}}"#.to_string(),
                r#"{"type":"spotDeploy","setDeployerTradingFeeShare":{"token":3,"share":"50%"}}"#.to_string(),
            ),
            (
                r#"{"type":"spotDeploy","setDeployerLabel":{"label":"L"}}"#.to_string(),
                r#"{"type":"spotDeploy","setDeployerLabel":{"label":"L"}}"#.to_string(),
            ),
            (
                format!(r#"{{"type":"spotDeploy","freezeUser":{{"token":3,"user":"{a1}","freeze":true}}}}"#),
                format!(r#"{{"type":"spotDeploy","freezeUser":{{"token":3,"user":"{a1}","freeze":true}}}}"#),
            ),
        ];
        for (input, expected) in &cases {
            let body = encode(&read(input)).unwrap_or_else(|| panic!("{input}"));
            assert_eq!(json_of(&body), *expected, "{input}");
        }
        for variant in ["enableFreezePrivilege", "revokeFreezePrivilege", "enableQuoteToken", "disableQuoteToken"] {
            let input = format!(r#"{{"type":"spotDeploy","{variant}":{{"token":9}}}}"#);
            assert_eq!(json_of(&encode(&read(&input)).unwrap()), input);
        }
    }

    #[test]
    fn uncovered_payloads_stay_unsigned() {
        for json in [
            r#"{"type":"noop"}"#,
            r#"{"type":"perpDeploy","registerAsset":{"maxGas":null,"assetRequest":{"coin":"","szDecimals":0,"oraclePx":"","marginTableId":1,"onlyIsolated":false},"dex":"","schema":null}}"#,
            r#"{"type":"perpDeploy","setOracle":{"dex":"","oraclePxs":[],"markPxs":[],"externalPerpPxs":[]}}"#,
        ] {
            if let Ok(action) = serde_json::from_str::<r::Action>(json) {
                assert_eq!(encode(&action), None, "{json}");
            }
        }
    }
}
