use node115_alt_trading_action_serialize::Action;
pub struct R(pub [u64; 9]);
pub struct C(pub u64);
pub struct D(pub u64);
unsafe extern "Rust" {
    safe fn user_sign_1(p: &node115_alt_trading_action_serialize::payloads::ApproveAgentAction3, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_11(p: &node115_alt_trading_action_serialize::payloads::LinkStakingUserAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_29(p: &node115_alt_trading_action_serialize::payloads::SpotSendAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_34(p: &node115_alt_trading_action_serialize::payloads::TokenDelegateAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_40(p: &node115_alt_trading_action_serialize::payloads::UsdSendAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_48(p: &node115_alt_trading_action_serialize::payloads::WithdrawAction3, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_49(p: &node115_alt_trading_action_serialize::payloads::GovProposeAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_50(p: &node115_alt_trading_action_serialize::payloads::GovVoteAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_51(p: &node115_alt_trading_action_serialize::payloads::UsdClassTransferAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_52(p: &node115_alt_trading_action_serialize::payloads::MultiSigAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_53(p: &node115_alt_trading_action_serialize::payloads::ConvertToMultiSigUserAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_54(p: &node115_alt_trading_action_serialize::payloads::ApproveBuilderFeeAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_61(p: &node115_alt_trading_action_serialize::payloads::CWithdrawAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_62(p: &node115_alt_trading_action_serialize::payloads::CDepositAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_63(p: &node115_alt_trading_action_serialize::payloads::CUserModifyAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_69(p: &node115_alt_trading_action_serialize::payloads::SendAssetAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_73(p: &node115_alt_trading_action_serialize::payloads::UserDexAbstractionAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_75(p: &node115_alt_trading_action_serialize::payloads::SendToEvmWithDataAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_76(p: &node115_alt_trading_action_serialize::payloads::UserPortfolioMarginAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_77(p: &node115_alt_trading_action_serialize::payloads::UserSetAbstractionAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
    safe fn user_sign_85(p: &node115_alt_trading_action_serialize::payloads::StakingLinkDisableTradingUserAction, mainnet: bool, c: &C, d: &D) -> Option<R>;
}
pub trait UserSigned {
    fn user_sign(&self, _mainnet: bool, _c: &C, _d: &D) -> Option<R> {
        None
    }
}
impl UserSigned for node115_alt_trading_action_serialize::user::NoopAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::ApproveAgentAction3 {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_1(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::BatchModifyAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::CancelAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::CancelByCloidAction {}
impl UserSigned for node115_alt_trading_action_serialize::user::ClaimRewardsAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::CreateSubAccountAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::CreateVaultAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::EvmRawTxAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::ForceIncreaseEpochAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::LiquidateAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::LinkStakingUserAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_11(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::ModifyAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::NetChildVaultPositionsAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::OrderAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::RegisterReferrerAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::RegisterValidatorAction {}
impl UserSigned for node115_alt_trading_action_serialize::validator::CValidatorAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::ScheduleCancelAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SetDisplayNameAction {}
impl UserSigned for node115_alt_trading_action_serialize::vote_global::VoteGlobalAction {}
impl UserSigned for node115_alt_trading_action_serialize::vote_global::ValidatorL1VoteAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::ValidatorL1StreamAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::ValidatorL1StatusAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::ValidatorL1UpdateReferenceOracleAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SetGlobalAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SetReferrerAction {}
impl UserSigned for node115_alt_trading_action_serialize::deploy::SpotDeployAction {}
impl UserSigned for node115_alt_trading_action_serialize::user::SpotUserAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SpotSendAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_29(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SignValidatorSetUpdateAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SubAccountModifyAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SubAccountTransferAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SubAccountSpotTransferAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::TokenDelegateAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_34(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::TwapCancelAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::TwapOrderAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::UpdateIsolatedMarginAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::TopUpStrictIsolatedMarginAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::UpdateUserLeverageAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::UsdSendAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_40(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::ValidatorSignWithdrawalAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::VaultDistributeAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::VaultModifyAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::VaultTransferAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::VoteEthDepositAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::VoteEthFinalizedValidatorSetUpdateAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::VoteEthFinalizedWithdrawalAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::WithdrawAction3 {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_48(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::GovProposeAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_49(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::GovVoteAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_50(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::UsdClassTransferAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_51(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::MultiSigAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_52(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::ConvertToMultiSigUserAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_53(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::ApproveBuilderFeeAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_54(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::StartFeeTrialAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SystemBoleAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SystemSpotSendAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::DeployerSendToEvmForFrozenUserAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SystemUsdClassTransferAction {}
impl UserSigned for node115_alt_trading_action_serialize::user::CSignerAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::CWithdrawAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_61(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::CDepositAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_62(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::CUserModifyAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_63(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::user::TestnetReassessFeesAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::EvmUserModifyAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::ReserveRequestWeightAction {}
impl UserSigned for node115_alt_trading_action_serialize::deploy::FinalizeEvmContractAction {}
impl UserSigned for node115_alt_trading_action_serialize::deploy::Hip3DeployAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SendAssetAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_69(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SystemApproveBuilderFeeAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SystemSendAssetAction {}
impl UserSigned for node115_alt_trading_action_serialize::user::AgentEnableDexAbstractionAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::UserDexAbstractionAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_73(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::BoleAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::SendToEvmWithDataAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_75(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::UserPortfolioMarginAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_76(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::UserSetAbstractionAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_77(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::AgentSetAbstractionAction {}
impl UserSigned for node115_alt_trading_action_serialize::user::UserOutcomeAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::GossipPriorityBidAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::AgentSendAssetAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::Hip3LiquidatorTransferAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::L1ValidatorVoteBridgeDepositAction {}
impl UserSigned for node115_alt_trading_action_serialize::deploy::AuthorizeAqav2RoleAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::StakingLinkDisableTradingUserAction {
    fn user_sign(&self, mainnet: bool, c: &C, d: &D) -> Option<R> { user_sign_85(self, mainnet, c, d) }
}
impl UserSigned for node115_alt_trading_action_serialize::payloads::VoteL1HashAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::VoteAbciDigestAction {}
impl UserSigned for node115_alt_trading_action_serialize::user::ActivateOutcomeDeployerAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::TrailingStopOrderAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::OutcomeDeployAction {}
impl UserSigned for node115_alt_trading_action_serialize::payloads::CDepositAction2 {}
