//! Typed counterpart of the #115 classifier at 0x36c30f0.
//! MultiSig forwards to the inner action without starting a new timing span.
use crate::dispatch::{Action, Modification, Rows};

/// 0x41d5cb0. Length errors are discarded by the predicate. The subsequent
/// selector rejects the oversized batch even if its first row increases risk.
#[inline(never)]
pub fn batch_reduction_flag(rows: &Rows<Modification>) -> u8 {
    u8::from(rows.0.len() > 10_000 || rows.0.iter().all(|row| row.flag))
}

impl<P, V> Action<P, V> {
    /// Byte passed to 0x2c206b0. The exhaustive match preserves the full
    /// table, including the default-false variants, in the comparison build.
    pub fn reduction_flag(&self) -> u8 {
        let mut action = self;
        loop {
            return match action {
                Action::Noop(_)
                | Action::ApproveAgent3(_)
                | Action::ClaimRewards(_)
                | Action::CreateSubAccount(_)
                | Action::CreateVault(_)
                | Action::EvmRawTx(_)
                | Action::ForceIncreaseEpoch(_)
                | Action::Liquidate(_)
                | Action::LinkStakingUser(_)
                | Action::NetChildVaultPositions(_)
                | Action::RegisterReferrer(_)
                | Action::RegisterValidator(_)
                | Action::CValidator(_)
                | Action::SetDisplayName(_)
                | Action::VoteGlobal(_)
                | Action::ValidatorL1Vote(_)
                | Action::ValidatorL1Stream(_)
                | Action::ValidatorL1Status(_)
                | Action::ValidatorL1UpdateReferenceOracle(_)
                | Action::SetGlobal(_)
                | Action::SetReferrer(_)
                | Action::SpotDeploy(_)
                | Action::SpotUser(_)
                | Action::SpotSend(_)
                | Action::SignValidatorSetUpdate(_)
                | Action::SubAccountModify(_)
                | Action::SubAccountTransfer(_)
                | Action::SubAccountSpotTransfer(_)
                | Action::TokenDelegate(_)
                | Action::UpdateIsolatedMargin(_)
                | Action::TopUpStrictIsolatedMargin(_)
                | Action::UpdateUserLeverage(_)
                | Action::UsdSend(_)
                | Action::ValidatorSignWithdrawal(_)
                | Action::VaultDistribute(_)
                | Action::VaultModify(_)
                | Action::VaultTransfer(_)
                | Action::VoteEthDeposit(_)
                | Action::VoteEthFinalizedValidatorSetUpdate(_)
                | Action::VoteEthFinalizedWithdrawal(_)
                | Action::Withdraw3(_)
                | Action::GovPropose(_)
                | Action::GovVote(_)
                | Action::UsdClassTransfer(_)
                | Action::ConvertToMultiSigUser(_)
                | Action::ApproveBuilderFee(_)
                | Action::StartFeeTrial(_)
                | Action::SystemBole(_)
                | Action::SystemSpotSend(_)
                | Action::DeployerSendToEvmForFrozenUser(_)
                | Action::SystemUsdClassTransfer(_)
                | Action::CSigner(_)
                | Action::CWithdraw(_)
                | Action::CDeposit(_)
                | Action::CUserModify(_)
                | Action::ReassessFees(_)
                | Action::EvmUserModify(_)
                | Action::ReserveRequestWeight(_)
                | Action::FinalizeEvmContract(_)
                | Action::Hip3Deploy(_)
                | Action::SendAsset(_)
                | Action::SystemApproveBuilderFee(_)
                | Action::SystemSendAsset(_)
                | Action::AgentEnableDexAbstraction(_)
                | Action::UserDexAbstraction(_)
                | Action::Bole(_)
                | Action::SendToEvmWithData(_)
                | Action::UserPortfolioMargin(_)
                | Action::UserSetAbstraction(_)
                | Action::AgentSetAbstraction(_)
                | Action::UserOutcome(_)
                | Action::GossipPriorityBid(_)
                | Action::AgentSendAsset(_)
                | Action::Hip3LiquidatorTransfer(_)
                | Action::L1ValidatorVoteBridgeDeposit(_)
                | Action::AuthorizeAqav2Role(_)
                | Action::StakingLinkDisableTradingUser(_)
                | Action::VoteL1Hash(_)
                | Action::VoteAbciDigest(_)
                | Action::ActivateOutcomeDeployer(_)
                | Action::TrailingStopOrder(_)
                | Action::OutcomeDeploy(_)
                | Action::CDeposit2(_) => 0,
                Action::BatchModify(rows) => batch_reduction_flag(rows),
                Action::Cancel(_) => 1,
                Action::CancelByCloid(_) => 1,
                Action::Modify(row) => row.flag as u8,
                Action::Order(rows) => rows.0.iter().all(|row| row.flag) as u8,
                Action::ScheduleCancel(_) => 1,
                Action::TwapCancel(_) => 1,
                Action::TwapOrder(row) => row.flag as u8,
                Action::MultiSig(nested) => {
                    action = &nested.inner;
                    continue;
                }
            };
        }
    }
}
