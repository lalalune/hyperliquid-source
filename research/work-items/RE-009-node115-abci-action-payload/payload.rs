#[repr(u16, align(16))]
pub enum Status {
    First = 0,
    Message(rmp_serde::encode::Error) = 193,
    Wide([u64; 13]) = 417,
}
type Special = Result<Option<Vec<u8>>, Status>;
unsafe extern "Rust" {
    safe fn order(p: &OrderAction) -> Special;
    safe fn multi(p: &MultiSigAction) -> Special;
}
fn special(a: &Action) -> Special {
    match a {
        Action::Order(p) => order(p),
        Action::MultiSig(p) => multi(p),
        Action::Noop(_) => Ok(None),
        Action::ApproveAgent3(_) => Ok(None),
        Action::BatchModify(_) => Ok(None),
        Action::Cancel(_) => Ok(None),
        Action::CancelByCloid(_) => Ok(None),
        Action::ClaimRewards(_) => Ok(None),
        Action::CreateSubAccount(_) => Ok(None),
        Action::CreateVault(_) => Ok(None),
        Action::EvmRawTx(_) => Ok(None),
        Action::ForceIncreaseEpoch(_) => Ok(None),
        Action::Liquidate(_) => Ok(None),
        Action::LinkStakingUser(_) => Ok(None),
        Action::Modify(_) => Ok(None),
        Action::NetChildVaultPositions(_) => Ok(None),
        Action::RegisterReferrer(_) => Ok(None),
        Action::RegisterValidator(_) => Ok(None),
        Action::CValidator(_) => Ok(None),
        Action::ScheduleCancel(_) => Ok(None),
        Action::SetDisplayName(_) => Ok(None),
        Action::VoteGlobal(_) => Ok(None),
        Action::ValidatorL1Vote(_) => Ok(None),
        Action::ValidatorL1Stream(_) => Ok(None),
        Action::ValidatorL1Status(_) => Ok(None),
        Action::ValidatorL1UpdateReferenceOracle(_) => Ok(None),
        Action::SetGlobal(_) => Ok(None),
        Action::SetReferrer(_) => Ok(None),
        Action::SpotDeploy(_) => Ok(None),
        Action::SpotUser(_) => Ok(None),
        Action::SpotSend(_) => Ok(None),
        Action::SignValidatorSetUpdate(_) => Ok(None),
        Action::SubAccountModify(_) => Ok(None),
        Action::SubAccountTransfer(_) => Ok(None),
        Action::SubAccountSpotTransfer(_) => Ok(None),
        Action::TokenDelegate(_) => Ok(None),
        Action::TwapCancel(_) => Ok(None),
        Action::TwapOrder(_) => Ok(None),
        Action::UpdateIsolatedMargin(_) => Ok(None),
        Action::TopUpStrictIsolatedMargin(_) => Ok(None),
        Action::UpdateUserLeverage(_) => Ok(None),
        Action::UsdSend(_) => Ok(None),
        Action::ValidatorSignWithdrawal(_) => Ok(None),
        Action::VaultDistribute(_) => Ok(None),
        Action::VaultModify(_) => Ok(None),
        Action::VaultTransfer(_) => Ok(None),
        Action::VoteEthDeposit(_) => Ok(None),
        Action::VoteEthFinalizedValidatorSetUpdate(_) => Ok(None),
        Action::VoteEthFinalizedWithdrawal(_) => Ok(None),
        Action::Withdraw3(_) => Ok(None),
        Action::GovPropose(_) => Ok(None),
        Action::GovVote(_) => Ok(None),
        Action::UsdClassTransfer(_) => Ok(None),
        Action::ConvertToMultiSigUser(_) => Ok(None),
        Action::ApproveBuilderFee(_) => Ok(None),
        Action::StartFeeTrial(_) => Ok(None),
        Action::SystemBole(_) => Ok(None),
        Action::SystemSpotSend(_) => Ok(None),
        Action::DeployerSendToEvmForFrozenUser(_) => Ok(None),
        Action::SystemUsdClassTransfer(_) => Ok(None),
        Action::CSigner(_) => Ok(None),
        Action::CWithdraw(_) => Ok(None),
        Action::CDeposit(_) => Ok(None),
        Action::CUserModify(_) => Ok(None),
        Action::ReassessFees(_) => Ok(None),
        Action::EvmUserModify(_) => Ok(None),
        Action::ReserveRequestWeight(_) => Ok(None),
        Action::FinalizeEvmContract(_) => Ok(None),
        Action::Hip3Deploy(_) => Ok(None),
        Action::SendAsset(_) => Ok(None),
        Action::SystemApproveBuilderFee(_) => Ok(None),
        Action::SystemSendAsset(_) => Ok(None),
        Action::AgentEnableDexAbstraction(_) => Ok(None),
        Action::UserDexAbstraction(_) => Ok(None),
        Action::Bole(_) => Ok(None),
        Action::SendToEvmWithData(_) => Ok(None),
        Action::UserPortfolioMargin(_) => Ok(None),
        Action::UserSetAbstraction(_) => Ok(None),
        Action::AgentSetAbstraction(_) => Ok(None),
        Action::UserOutcome(_) => Ok(None),
        Action::GossipPriorityBid(_) => Ok(None),
        Action::AgentSendAsset(_) => Ok(None),
        Action::Hip3LiquidatorTransfer(_) => Ok(None),
        Action::L1ValidatorVoteBridgeDeposit(_) => Ok(None),
        Action::AuthorizeAqav2Role(_) => Ok(None),
        Action::StakingLinkDisableTradingUser(_) => Ok(None),
        Action::VoteL1Hash(_) => Ok(None),
        Action::VoteAbciDigest(_) => Ok(None),
        Action::ActivateOutcomeDeployer(_) => Ok(None),
        Action::TrailingStopOrder(_) => Ok(None),
        Action::OutcomeDeploy(_) => Ok(None),
        Action::CDeposit2(_) => Ok(None),
    }
}
#[inline(never)]
pub fn payload(a: &Action) -> Result<Vec<u8>, Status> {
    if let Some(v) = special(a)? {
        return Ok(v);
    }
    Ok([vec![0], rmp_serde::to_vec(a).map_err(Status::Message)?].concat())
}
fn main() {
    std::hint::black_box(<[Vec<u8>]>::concat::<u8> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<[Vec<u8>; 2]> as *const ());

    std::hint::black_box(payload as *const ());
    std::hint::black_box(encode_compact as *const ());
}
