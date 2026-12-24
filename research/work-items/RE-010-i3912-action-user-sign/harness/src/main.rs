use hooks::{UserSigned, C, D, R};
use node115_alt_trading_action_serialize::Action;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline]
fn user_signed(a: &Action, mainnet: bool, c: &C, d: &D) -> R {
    match a {
        Action::Noop(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ApproveAgent3(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::BatchModify(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::Cancel(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::CancelByCloid(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ClaimRewards(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::CreateSubAccount(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::CreateVault(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::EvmRawTx(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ForceIncreaseEpoch(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::Liquidate(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::LinkStakingUser(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::Modify(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::NetChildVaultPositions(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::Order(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::RegisterReferrer(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::RegisterValidator(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::CValidator(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ScheduleCancel(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SetDisplayName(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::VoteGlobal(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ValidatorL1Vote(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ValidatorL1Stream(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ValidatorL1Status(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ValidatorL1UpdateReferenceOracle(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SetGlobal(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SetReferrer(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SpotDeploy(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SpotUser(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SpotSend(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SignValidatorSetUpdate(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SubAccountModify(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SubAccountTransfer(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SubAccountSpotTransfer(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::TokenDelegate(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::TwapCancel(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::TwapOrder(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::UpdateIsolatedMargin(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::TopUpStrictIsolatedMargin(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::UpdateUserLeverage(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::UsdSend(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ValidatorSignWithdrawal(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::VaultDistribute(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::VaultModify(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::VaultTransfer(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::VoteEthDeposit(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::VoteEthFinalizedValidatorSetUpdate(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::VoteEthFinalizedWithdrawal(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::Withdraw3(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::GovPropose(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::GovVote(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::UsdClassTransfer(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::MultiSig(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ConvertToMultiSigUser(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ApproveBuilderFee(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::StartFeeTrial(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SystemBole(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SystemSpotSend(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::DeployerSendToEvmForFrozenUser(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SystemUsdClassTransfer(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::CSigner(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::CWithdraw(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::CDeposit(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::CUserModify(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ReassessFees(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::EvmUserModify(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ReserveRequestWeight(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::FinalizeEvmContract(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::Hip3Deploy(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SendAsset(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SystemApproveBuilderFee(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SystemSendAsset(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::AgentEnableDexAbstraction(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::UserDexAbstraction(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::Bole(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::SendToEvmWithData(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::UserPortfolioMargin(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::UserSetAbstraction(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::AgentSetAbstraction(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::UserOutcome(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::GossipPriorityBid(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::AgentSendAsset(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::Hip3LiquidatorTransfer(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::L1ValidatorVoteBridgeDeposit(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::AuthorizeAqav2Role(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::StakingLinkDisableTradingUser(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::VoteL1Hash(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::VoteAbciDigest(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::ActivateOutcomeDeployer(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::TrailingStopOrder(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::OutcomeDeploy(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
        Action::CDeposit2(x) => match x.user_sign(mainnet, c, d) { Some(r) => r, None => l1_sign(a, mainnet, c, d) },
    }
}
#[inline(never)]
pub fn sign(a: &Action, mainnet: bool, c: &C, d: &D) -> R {
    user_signed(a, mainnet, c, d)
}
/// Stand-in for the L1 action signer 0x36aaf10 (foundation): defined here so the call is direct, as in node #115.
#[inline(never)]
pub fn l1_sign(a: &Action, mainnet: bool, c: &C, d: &D) -> R {
    std::hint::black_box((a, mainnet, c, d));
    R([0; 9])
}
pub fn main() {
    black_box(sign as fn(&_, _, &_, &_) -> _);
}
