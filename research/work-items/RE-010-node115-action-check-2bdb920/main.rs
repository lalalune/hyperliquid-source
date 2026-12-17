//! RE-010 probe for 0x2bdb920: per-action check over the 92-variant Action.
#![allow(dead_code)]
use std::collections::BTreeSet;
use std::hint::black_box;

pub type P = [u64; 29];
pub type Rows = Vec<[u64; 10]>;
#[repr(C)]
pub struct Net { pub pre: [u64; 3], pub rows: Rows, pub rest: [u64; 23] }
#[repr(C)]
pub struct Mod { pub pre: [u8; 0x38], pub asset: u32, pub rest: [u8; 0xac] }
#[repr(C)]
pub struct Twap { pub pre: [u8; 0x48], pub asset: u32, pub rest: [u8; 0x9c] }
#[repr(C)]
pub struct Nested { pub prefix: [u64; 3], pub inner: Box<Action> }
#[repr(u64)]
pub enum V {
    V0([u64; 29]),
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    V18,
    V19,
    V20,
    V21,
    V22,
    V23,
    V24,
    V25,
    V26,
    V27,
    V28,
    V29,
    V30,
    V31,
    V32,
    V33,
    V34,
    V35,
    V36,
    V37,
    V38,
    V39,
    V40,
    V41,
    V42,
    V43,
    V44,
    V45,
    V46,
    V47,
    V48,
    V49,
    V50,
    V51,
    V52,
    V53,
    V54,
    V55,
    V56,
    V57,
    V58,
    V59,
    V60,
    V61,
    V62,
    V63,
    V64,
    V65,
    V66,
    V67,
    V68,
    V69,
    V70,
    V71,
    V72,
    V73,
    V74,
    V75,
    V76,
    V77,
    V78,
    V79,
    V80,
    V81,
    V82,
    V83,
    V84,
    V85,
    V86,
    V87,
    V88,
    V89,
    V90,
    V91,
    V92,
    V93,
    V94,
    V95,
    V96,
    V97,
    V98,
    V99,
    V100,
    V101,
    V102,
    V103,
    V104,
    V105,
    V106,
    V107,
    V108,
    V109,
    V110,
    V111,
    V112,
    V113,
    V114,
    V115,
    V116,
    V117,
    V118,
    V119,
    V120,
    V121,
    V122,
    V123,
    V124,
    V125,
    V126,
    V127,
    V128,
    V129,
    V130,
    V131,
    V132,
    V133,
}
pub enum Action {
    Noop(()),
    ApproveAgent3(P),
    BatchModify(Rows),
    Cancel(P),
    CancelByCloid(P),
    ClaimRewards(()),
    CreateSubAccount(P),
    CreateVault(P),
    EvmRawTx(P),
    ForceIncreaseEpoch(P),
    Liquidate(P),
    LinkStakingUser(P),
    Modify(Mod),
    NetChildVaultPositions(Net),
    Order(P),
    RegisterReferrer(P),
    RegisterValidator(P),
    CValidator(P),
    ScheduleCancel([u64; 2]),
    SetDisplayName(P),
    VoteGlobal(V),
    ValidatorL1Vote(P),
    ValidatorL1Stream([u64; 3]),
    ValidatorL1Status(P),
    ValidatorL1UpdateReferenceOracle(P),
    SetGlobal(P),
    SetReferrer(P),
    SpotDeploy(P),
    SpotUser(u32),
    SpotSend(P),
    SignValidatorSetUpdate(P),
    SubAccountModify(P),
    SubAccountTransfer(P),
    SubAccountSpotTransfer(P),
    TokenDelegate(P),
    TwapCancel((u64, u32)),
    TwapOrder(Twap),
    UpdateIsolatedMargin(P),
    TopUpStrictIsolatedMargin(P),
    UpdateUserLeverage(P),
    UsdSend(P),
    ValidatorSignWithdrawal(P),
    VaultDistribute(P),
    VaultModify(P),
    VaultTransfer(P),
    VoteEthDeposit(P),
    VoteEthFinalizedValidatorSetUpdate(P),
    VoteEthFinalizedWithdrawal(P),
    Withdraw3(P),
    GovPropose(P),
    GovVote(P),
    UsdClassTransfer(P),
    MultiSig(Nested),
    ConvertToMultiSigUser(P),
    ApproveBuilderFee(P),
    StartFeeTrial(P),
    SystemBole(P),
    SystemSpotSend(P),
    DeployerSendToEvmForFrozenUser(P),
    SystemUsdClassTransfer(P),
    CSigner(P),
    CWithdraw([u64; 5]),
    CDeposit([u64; 5]),
    CUserModify(P),
    ReassessFees(()),
    EvmUserModify(u32),
    ReserveRequestWeight(P),
    FinalizeEvmContract(P),
    Hip3Deploy(P),
    SendAsset(P),
    SystemApproveBuilderFee(P),
    SystemSendAsset(P),
    AgentEnableDexAbstraction(()),
    UserDexAbstraction(P),
    Bole(P),
    SendToEvmWithData(P),
    UserPortfolioMargin(P),
    UserSetAbstraction(P),
    AgentSetAbstraction(u32),
    UserOutcome(P),
    GossipPriorityBid(P),
    AgentSendAsset(P),
    Hip3LiquidatorTransfer(P),
    L1ValidatorVoteBridgeDeposit(P),
    AuthorizeAqav2Role(P),
    StakingLinkDisableTradingUser(P),
    VoteL1Hash(P),
    VoteAbciDigest(P),
    ActivateOutcomeDeployer(P),
    TrailingStopOrder(P),
    OutcomeDeploy(P),
    CDeposit2(u64),
}
pub struct Ctx([u64; 0x200]);

#[repr(u16)]
pub enum Error<'a> {
    First = 0,
    TooMany(&'a Rows) = 0x158,
    Other([u64; 4]) = 0x1a1,
}
pub type Out<'a> = Result<Option<BTreeSet<u32>>, Error<'a>>;

#[inline(never)]
fn batch<'a>(rows: &'a Rows, ctx: &Ctx) -> Out<'a> {
    black_box((rows, ctx, 1));
    black_box(Ok(None))
}
#[inline(never)]
fn net<'a>(rows: &'a Rows, ctx: &Ctx) -> Out<'a> {
    black_box((rows, ctx, 2));
    black_box(Ok(None))
}
#[inline(never)]
fn asset<'a>(asset: u32, ctx: &Ctx) -> Out<'a> {
    black_box((asset, ctx, 3));
    black_box(Ok(None))
}
#[inline(never)]
fn cancel<'a>(v: &'a P, ctx: &Ctx) -> Out<'a> {
    black_box((v, ctx, 4));
    black_box(Ok(None))
}
#[inline(never)]
fn cancel_by_cloid<'a>(v: &'a P, ctx: &Ctx) -> Out<'a> {
    black_box((v, ctx, 5));
    black_box(Ok(None))
}
#[inline(never)]
fn create_vault<'a>(v: &'a P, ctx: &Ctx) -> Out<'a> {
    black_box((v, ctx, 6));
    black_box(Ok(None))
}
#[inline(never)]
fn liquidate<'a>(v: &'a P, ctx: &Ctx) -> Out<'a> {
    black_box((v, ctx, 7));
    black_box(Ok(None))
}
#[inline(never)]
fn order<'a>(v: &'a P, ctx: &Ctx) -> Out<'a> {
    black_box((v, ctx, 8));
    black_box(Ok(None))
}
#[inline(never)]
fn vault_distribute<'a>(v: &'a P, ctx: &Ctx) -> Out<'a> {
    black_box((v, ctx, 9));
    black_box(Ok(None))
}
#[inline(never)]
fn vault_modify<'a>(v: &'a P, ctx: &Ctx) -> Out<'a> {
    black_box((v, ctx, 10));
    black_box(Ok(None))
}
#[inline(never)]
fn vault_transfer<'a>(v: &'a P, ctx: &Ctx) -> Out<'a> {
    black_box((v, ctx, 11));
    black_box(Ok(None))
}

#[inline(never)]
pub fn check<'a>(action: &'a Action, ctx: &Ctx) -> Out<'a> {
    match action {
            Action::MultiSig(n) => check(&n.inner, ctx),
            Action::ApproveAgent3(..) | Action::ClaimRewards(..) | Action::CreateSubAccount(..) | Action::EvmRawTx(..) | Action::ForceIncreaseEpoch(..) | Action::LinkStakingUser(..) | Action::RegisterReferrer(..) | Action::RegisterValidator(..) | Action::CValidator(..) | Action::SetDisplayName(..) | Action::VoteGlobal(..) | Action::ValidatorL1Vote(..) | Action::ValidatorL1Stream(..) | Action::ValidatorL1Status(..) | Action::ValidatorL1UpdateReferenceOracle(..) | Action::SetGlobal(..) | Action::SetReferrer(..) | Action::SpotDeploy(..) | Action::SpotSend(..) | Action::SignValidatorSetUpdate(..) | Action::SubAccountModify(..) | Action::SubAccountTransfer(..) | Action::SubAccountSpotTransfer(..) | Action::TokenDelegate(..) | Action::UsdSend(..) | Action::ValidatorSignWithdrawal(..) | Action::VoteEthDeposit(..) | Action::VoteEthFinalizedValidatorSetUpdate(..) | Action::VoteEthFinalizedWithdrawal(..) | Action::Withdraw3(..) | Action::GovPropose(..) | Action::GovVote(..) | Action::UsdClassTransfer(..) | Action::ConvertToMultiSigUser(..) | Action::ApproveBuilderFee(..) | Action::StartFeeTrial(..) | Action::SystemBole(..) | Action::SystemSpotSend(..) | Action::DeployerSendToEvmForFrozenUser(..) | Action::SystemUsdClassTransfer(..) | Action::CSigner(..) | Action::CWithdraw(..) | Action::CDeposit(..) | Action::CUserModify(..) | Action::ReassessFees(..) | Action::EvmUserModify(..) | Action::ReserveRequestWeight(..) | Action::FinalizeEvmContract(..) | Action::Hip3Deploy(..) | Action::SendAsset(..) | Action::SystemApproveBuilderFee(..) | Action::SystemSendAsset(..) | Action::UserDexAbstraction(..) | Action::SendToEvmWithData(..) | Action::UserPortfolioMargin(..) | Action::UserSetAbstraction(..) | Action::GossipPriorityBid(..) | Action::AgentSendAsset(..) | Action::Hip3LiquidatorTransfer(..) | Action::L1ValidatorVoteBridgeDeposit(..) | Action::AuthorizeAqav2Role(..) | Action::StakingLinkDisableTradingUser(..) | Action::VoteL1Hash(..) | Action::VoteAbciDigest(..) | Action::ActivateOutcomeDeployer(..) | Action::OutcomeDeploy(..) | Action::CDeposit2(..) => Ok(None),
            Action::Noop(..) | Action::ScheduleCancel(..) | Action::SpotUser(..) | Action::AgentEnableDexAbstraction(..) | Action::Bole(..) | Action::AgentSetAbstraction(..) | Action::UserOutcome(..) => Ok(Some(BTreeSet::new())),
            Action::TwapCancel(c) => asset(c.1, ctx),
            Action::UpdateIsolatedMargin(p) => asset(p[1] as u32, ctx),
            Action::Order(v) => order(v, ctx),
            Action::Liquidate(v) => liquidate(v, ctx),
            Action::Modify(m) => asset(m.asset, ctx),
            Action::CancelByCloid(v) => cancel_by_cloid(v, ctx),
            Action::BatchModify(rows) => if rows.len() <= 10_000 { batch(rows, ctx) } else { Err(Error::TooMany(rows)) },
            Action::TwapOrder(t) => asset(t.asset, ctx),
            Action::NetChildVaultPositions(n) => if n.rows.len() <= 10_000 { net(&n.rows, ctx) } else { Err(Error::TooMany(&n.rows)) },
            Action::VaultDistribute(v) => vault_distribute(v, ctx),
            Action::CreateVault(v) => create_vault(v, ctx),
            Action::Cancel(v) => cancel(v, ctx),
            Action::VaultModify(v) => vault_modify(v, ctx),
            Action::TopUpStrictIsolatedMargin(p) => asset(p[3] as u32, ctx),
            Action::VaultTransfer(v) => vault_transfer(v, ctx),
            Action::UpdateUserLeverage(p) => asset((p[0] >> 32) as u32, ctx),
            Action::TrailingStopOrder(p) => asset(p[10] as u32, ctx),
    }
}

fn main() {
    black_box(check as for<'a> fn(&'a Action, &Ctx) -> Out<'a>);
}

const _: () = {
    assert!(std::mem::size_of::<Action>() == 0xf0);
    assert!(std::mem::size_of::<Out>() == 0x28);
};
