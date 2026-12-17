#![forbid(unsafe_code)]
use classifier::{
    dexes::Dexes,
    err::L1Err,
    meta::SpotMeta,
    resolve::{asset_46aac00, Asset},
};
use std::collections::BTreeSet;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Context {
    pre: [u8; 0x90],
    spot: SpotMeta,
    rest: [u8; 0x7c0 - 0x90 - size_of::<SpotMeta>()],
    dexes: Dexes,
}
#[inline(never)]
pub fn asset(id: u32, ctx: &Context) -> Result<Option<BTreeSet<u64>>, L1Err> {
    let mut groups = BTreeSet::new();
    match asset_46aac00(id, &ctx.dexes, &ctx.spot)? {
        Asset::Spot(_) => return Err(L1Err::Spot),
        Asset::Perp(n) => {
            groups.insert(n / 10_000);
        }
    }
    Ok(Some(groups))
}
#[inline(always)]
fn collect_groups<I: Iterator<Item = u32>>(
    ids: impl FnOnce() -> I,
    ctx: &Context,
) -> Result<Option<BTreeSet<u64>>, L1Err> {
    let mut groups = BTreeSet::new();
    for id in ids() {
        match asset_46aac00(id, &ctx.dexes, &ctx.spot)? {
            Asset::Spot(_) => return Err(L1Err::Spot),
            Asset::Perp(n) => {
                groups.insert(n / 10_000);
            }
        }
    }
    Ok(Some(groups))
}

#[inline(never)]
pub fn order(rows: &Vec<[u64; 7]>, ctx: &Context) -> Result<Option<BTreeSet<u64>>, L1Err> {
    collect_groups(|| rows.iter().map(|r| r[4] as u32), ctx)
}
#[inline(never)]
pub fn batch(rows: &Vec<[u64; 10]>, ctx: &Context) -> Result<Option<BTreeSet<u64>>, L1Err> {
    collect_groups(|| rows.iter().map(|r| r[7] as u32), ctx)
}
#[inline(never)]
pub fn cancel(rows: &Vec<[u64; 2]>, ctx: &Context) -> Result<Option<BTreeSet<u64>>, L1Err> {
    if rows.len().min(10_001) == 10_001 {
        return Err(L1Err::TooMany(std::ptr::from_ref(rows).cast()));
    };
    let ids = rows.iter().map(|r| r[1] as u32);
    collect_groups(|| ids, ctx)
}
#[inline(never)]
pub fn cancel_by_cloid(
    rows: &Vec<[u32; 5]>,
    ctx: &Context,
) -> Result<Option<BTreeSet<u64>>, L1Err> {
    if rows.len().min(10_001) == 10_001 {
        return Err(L1Err::TooMany(std::ptr::from_ref(rows).cast()));
    };
    let ids = rows.iter().map(|r| r[4]);
    collect_groups(|| ids, ctx)
}

use std::hint::black_box;

// Opaque payload for unobserved fields. V supplies the niche for the outer action.
pub type P = [u64; 29];
pub type Rows = Vec<[u64; 10]>;
#[repr(C)]
pub struct Net {
    pub vaults: BTreeSet<[u8; 20]>,
    pub rows: BTreeSet<u32>,
}
#[repr(C)]
pub struct Mod {
    pub pre: [u8; 0x38],
    pub asset: u32,
    pub rest: [u8; 0xac],
}
#[repr(C)]
pub struct Twap {
    pub pre: [u8; 0x48],
    pub asset: u32,
    pub rest: [u8; 0x9c],
}
#[repr(C)]
pub struct Nested {
    pub prefix: [u64; 3],
    pub inner: Box<Action>,
}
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
    Cancel(Vec<[u64; 2]>),
    CancelByCloid(Vec<[u32; 5]>),
    ClaimRewards(()),
    CreateSubAccount(P),
    CreateVault([u64; 6]),
    EvmRawTx(P),
    ForceIncreaseEpoch(P),
    Liquidate(Request),
    LinkStakingUser(P),
    Modify(Mod),
    NetChildVaultPositions(Net),
    Order(Vec<[u64; 7]>),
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
    VaultDistribute([u64; 4]),
    VaultModify([u64; 3]),
    VaultTransfer([u64; 5]),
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
mod router {
    use super::*;
    #[inline(never)]
    pub fn check(action: &Action, ctx: &Context) -> Out {
        match action {
            Action::MultiSig(n) => check(&n.inner, ctx),
            Action::ApproveAgent3(..) => Ok(None),
            Action::ClaimRewards(..) => Ok(None),
            Action::CreateSubAccount(..) => Ok(None),
            Action::EvmRawTx(..) => Ok(None),
            Action::ForceIncreaseEpoch(..) => Ok(None),
            Action::LinkStakingUser(..) => Ok(None),
            Action::RegisterReferrer(..) => Ok(None),
            Action::RegisterValidator(..) => Ok(None),
            Action::CValidator(..) => Ok(None),
            Action::SetDisplayName(..) => Ok(None),
            Action::VoteGlobal(..) => Ok(None),
            Action::ValidatorL1Vote(..) => Ok(None),
            Action::ValidatorL1Stream(..) => Ok(None),
            Action::ValidatorL1Status(..) => Ok(None),
            Action::ValidatorL1UpdateReferenceOracle(..) => Ok(None),
            Action::SetGlobal(..) => Ok(None),
            Action::SetReferrer(..) => Ok(None),
            Action::SpotDeploy(..) => Ok(None),
            Action::SpotSend(..) => Ok(None),
            Action::SignValidatorSetUpdate(..) => Ok(None),
            Action::SubAccountModify(..) => Ok(None),
            Action::SubAccountTransfer(..) => Ok(None),
            Action::SubAccountSpotTransfer(..) => Ok(None),
            Action::TokenDelegate(..) => Ok(None),
            Action::UsdSend(..) => Ok(None),
            Action::ValidatorSignWithdrawal(..) => Ok(None),
            Action::VoteEthDeposit(..) => Ok(None),
            Action::VoteEthFinalizedValidatorSetUpdate(..) => Ok(None),
            Action::VoteEthFinalizedWithdrawal(..) => Ok(None),
            Action::Withdraw3(..) => Ok(None),
            Action::GovPropose(..) => Ok(None),
            Action::GovVote(..) => Ok(None),
            Action::UsdClassTransfer(..) => Ok(None),
            Action::ConvertToMultiSigUser(..) => Ok(None),
            Action::ApproveBuilderFee(..) => Ok(None),
            Action::StartFeeTrial(..) => Ok(None),
            Action::SystemBole(..) => Ok(None),
            Action::SystemSpotSend(..) => Ok(None),
            Action::DeployerSendToEvmForFrozenUser(..) => Ok(None),
            Action::SystemUsdClassTransfer(..) => Ok(None),
            Action::CSigner(..) => Ok(None),
            Action::CWithdraw(..) => Ok(None),
            Action::CDeposit(..) => Ok(None),
            Action::CUserModify(..) => Ok(None),
            Action::ReassessFees(..) => Ok(None),
            Action::EvmUserModify(..) => Ok(None),
            Action::ReserveRequestWeight(..) => Ok(None),
            Action::FinalizeEvmContract(..) => Ok(None),
            Action::Hip3Deploy(..) => Ok(None),
            Action::SendAsset(..) => Ok(None),
            Action::SystemApproveBuilderFee(..) => Ok(None),
            Action::SystemSendAsset(..) => Ok(None),
            Action::UserDexAbstraction(..) => Ok(None),
            Action::SendToEvmWithData(..) => Ok(None),
            Action::UserPortfolioMargin(..) => Ok(None),
            Action::UserSetAbstraction(..) => Ok(None),
            Action::GossipPriorityBid(..) => Ok(None),
            Action::AgentSendAsset(..) => Ok(None),
            Action::Hip3LiquidatorTransfer(..) => Ok(None),
            Action::L1ValidatorVoteBridgeDeposit(..) => Ok(None),
            Action::AuthorizeAqav2Role(..) => Ok(None),
            Action::StakingLinkDisableTradingUser(..) => Ok(None),
            Action::VoteL1Hash(..) => Ok(None),
            Action::VoteAbciDigest(..) => Ok(None),
            Action::ActivateOutcomeDeployer(..) => Ok(None),
            Action::OutcomeDeploy(..) => Ok(None),
            Action::CDeposit2(..) => Ok(None),
            Action::Noop(..) => Ok(Some(BTreeSet::new())),
            Action::ScheduleCancel(..) => Ok(Some(BTreeSet::new())),
            Action::SpotUser(..) => Ok(Some(BTreeSet::new())),
            Action::AgentEnableDexAbstraction(..) => Ok(Some(BTreeSet::new())),
            Action::Bole(..) => Ok(Some(BTreeSet::new())),
            Action::AgentSetAbstraction(..) => Ok(Some(BTreeSet::new())),
            Action::UserOutcome(..) => Ok(Some(BTreeSet::new())),
            Action::TwapCancel(c) => asset(c.1, ctx),
            Action::UpdateIsolatedMargin(p) => asset(p[1] as u32, ctx),
            Action::Order(v) => order(v, ctx),
            Action::Liquidate(v) => liquidate(v, ctx),
            Action::Modify(m) => asset(m.asset, ctx),
            Action::CancelByCloid(v) => cancel_by_cloid(v, ctx),
            Action::BatchModify(rows) => {
                if rows.len() <= 10_000 {
                    batch(rows, ctx)
                } else {
                    Err(L1Err::TooMany(std::ptr::from_ref(rows).cast()))
                }
            }
            Action::TwapOrder(t) => asset(t.asset, ctx),
            Action::NetChildVaultPositions(n) => net_guard(n, ctx),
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

    #[inline(always)]
    fn net_guard(n: &Net, ctx: &Context) -> Out {
        if n.rows.len().min(10001) == 10001 {
            Err(L1Err::TooMany(std::ptr::from_ref(&n.rows).cast()))
        } else {
            Ok(())
        }?;
        net(&n.rows, ctx)
    }
}
use router::check;
type Out = Result<Option<BTreeSet<u64>>, L1Err>;
#[inline(never)]
fn net(rows: &BTreeSet<u32>, ctx: &Context) -> Out {
    collect_groups(|| rows.iter().copied(), ctx)
}
#[allow(dead_code)]
#[path = "../../../src/node115-alt-trading-first-party/src/l1_map.rs"]
mod l1_map;
pub enum Request {
    Cross(Option<l1_map::L1Map<[u8; 20], BTreeSet<u32>>>),
    Isolated(u32),
}
#[inline(never)]
fn liquidate(req: &Request, ctx: &Context) -> Out {
    let mut groups = BTreeSet::new();
    let mut add = |id| {
        match asset_46aac00(id, &ctx.dexes, &ctx.spot)? {
            Asset::Spot(_) => return Err(L1Err::Spot),
            Asset::Perp(n) => {
                groups.insert(n / 10000);
            }
        }
        Ok(())
    };
    match req {
        Request::Isolated(id) => add(*id)?,
        Request::Cross(None) => {}
        Request::Cross(Some(rows)) => {
            if (match rows {
                l1_map::L1Map::Ring(q) => q.len(),
                l1_map::L1Map::Tree(m) => m.len(),
            }) > 10000
            {
                return Err(L1Err::TooMany(std::ptr::from_ref(req).cast()));
            }
            for (_, assets) in rows.iter() {
                if assets.len() > 10000 {
                    return Err(L1Err::TooMany(std::ptr::from_ref(assets).cast()));
                }
                for &id in assets {
                    add(id)?;
                }
            }
        }
    }
    Ok(Some(groups))
}

mod vault_modify {
    use super::*;
    #[inline(never)]
    pub fn vault_modify(_payload: &[u64; 3], _ctx: &Context) -> Out {
        let mut groups = BTreeSet::new();
        groups.insert(0);
        Ok(Some(groups))
    }
}
use vault_modify::vault_modify;

mod vault_distribute {
    use super::*;
    #[inline(never)]
    pub fn vault_distribute(_payload: &[u64; 4], _ctx: &Context) -> Out {
        let mut groups = BTreeSet::new();
        groups.insert(0);
        Ok(Some(groups))
    }
}
use vault_distribute::vault_distribute;

mod vault_transfer {
    use super::*;
    #[inline(never)]
    pub fn vault_transfer(_payload: &[u64; 5], _ctx: &Context) -> Out {
        let mut groups = BTreeSet::new();
        groups.insert(0);
        Ok(Some(groups))
    }
}
use vault_transfer::vault_transfer;

mod create_vault {
    use super::*;
    #[inline(never)]
    pub fn create_vault(_payload: &[u64; 6], _ctx: &Context) -> Out {
        let mut groups = BTreeSet::new();
        groups.insert(0);
        Ok(Some(groups))
    }
}
use create_vault::create_vault;

// Retain the borrowed entry points, including otherwise unused arguments.
fn main() {
    black_box([
        net as *const (),
        batch as *const (),
        order as *const (),
        asset as *const (),
        cancel as *const (),
        cancel_by_cloid as *const (),
        liquidate as *const (),
    ]);
    black_box([
        check as *const (),
        vault_modify as *const (),
        vault_distribute as *const (),
        vault_transfer as *const (),
        create_vault as *const (),
    ]);
    classifier::err::anchor();
    classifier::resolve::anchor();
    classifier::meta::anchor();
}

#[cfg(test)]
mod tests {
    use super::*;
    use classifier::{dexes::Dex, meta::Outcomes};

    fn context() -> Context {
        let dex = || Dex {
            infos: vec![[0; 10]; 2],
            pad18: [0; 159],
        };
        Context {
            pre: [0; 0x90],
            rest: [0; 0x7c0 - 0x90 - size_of::<SpotMeta>()],
            spot: SpotMeta {
                spot_infos: vec![],
                token_infos: vec![],
                pad30: [0; 3],
                outcomes: Outcomes([0; 9]),
            },
            dexes: Dexes(vec![dex(), dex()]),
        }
    }

    #[test]
    fn layout_and_multi_sig() {
        assert_eq!(size_of::<Action>(), 0xf0);
        assert_eq!(size_of::<Out>(), 112);
        assert_eq!(std::mem::offset_of!(Net, rows), 24);
        let ctx = context();
        assert!(check(&Action::VoteGlobal(V::V133), &ctx).unwrap().is_none());
        let wrap = |a| {
            Action::MultiSig(Nested {
                prefix: [0; 3],
                inner: Box::new(a),
            })
        };
        assert_eq!(
            check(&wrap(wrap(Action::Noop(()))), &ctx).unwrap(),
            Some(BTreeSet::new())
        );
        for action in [
            Action::VaultTransfer([0; 5]),
            Action::VaultModify([0; 3]),
            Action::VaultDistribute([0; 4]),
            Action::CreateVault([0; 6]),
        ] {
            assert_eq!(
                check(&wrap(action), &ctx).unwrap(),
                Some(BTreeSet::from([0]))
            );
        }
    }

    #[test]
    fn guards_precede_classification() {
        let ctx = context();
        for n in [10000, 10001] {
            let mut rows = vec![[0; 10]; n];
            rows[0][7] = 3;
            let batch = Action::BatchModify(rows);
            let net = Action::NetChildVaultPositions(Net {
                vaults: BTreeSet::new(),
                rows: (3..3 + n as u32).collect(),
            });
            for a in [&batch, &net] {
                let err = check(a, &ctx).unwrap_err();
                if n == 10000 {
                    assert!(matches!(err, L1Err::UnknownAsset(3)));
                } else {
                    let ptr = match a {
                        Action::BatchModify(r) => std::ptr::from_ref(r).cast(),
                        Action::NetChildVaultPositions(n) => std::ptr::from_ref(&n.rows).cast(),
                        _ => unreachable!(),
                    };
                    assert!(matches!(err,L1Err::TooMany(p) if p==ptr));
                }
            }
        }
    }

    #[test]
    fn selection_and_deduplication() {
        let ctx = context();
        for a in [
            Action::TwapCancel((7, 110000)),
            Action::Liquidate(Request::Isolated(110000)),
            Action::UpdateUserLeverage({
                let mut p = [0; 29];
                p[0] = 110000 << 32;
                p
            }),
        ] {
            assert_eq!(check(&a, &ctx).unwrap(), Some(BTreeSet::from([1])));
        }
        let assets = BTreeSet::from([0, 1, 110000]);
        let net = Action::NetChildVaultPositions(Net {
            vaults: BTreeSet::new(),
            rows: assets.clone(),
        });
        let cross = Action::Liquidate(Request::Cross(Some(l1_map::L1Map::Ring(
            [([0; 20], assets)].into(),
        ))));
        for a in [net, cross] {
            assert_eq!(check(&a, &ctx).unwrap(), Some(BTreeSet::from([0, 1])));
        }
    }
}
