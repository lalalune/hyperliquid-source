//! Admission-key switch at 0x2bdb5b0 in node #115. The input is an
//! already decoded action. All offsets below are relative to its payload.
use crate::checks::{AdmissionKey, Selection};
use crate::dispatch::{Action, Modification, OrderRow, Rows};
use std::slice::Iter;

/// Opaque 232-byte payload, projected as little-endian x86-64 words.
pub type Payload = [u32; 58];

/// The same one-element owning iterator reaches 0x2785b80 from seven arms.
pub struct SingleAsset<'a, C> {
    pub iter: std::array::IntoIter<u32, 1>,
    pub context: &'a C,
}

pub trait KeySelectors: Sized {
    type Error;
    fn asset(request: SingleAsset<'_, Self>) -> Result<Selection, Self::Error>;
    fn orders(request: (Iter<'_, OrderRow>, &Self)) -> Result<Selection, Self::Error>;
    fn batch_modify(payload: &Rows<Modification>, context: &Self)
        -> Result<Selection, Self::Error>;
    fn cancel(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn cancel_by_cloid(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn create_vault(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn liquidate(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn net_child_vault_positions(
        payload: &Payload,
        context: &Self,
    ) -> Result<Selection, Self::Error>;
    fn spot_send(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn sub_account_transfer(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn vault_distribute(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn vault_modify(payload: &[u8; 22], context: &Self) -> Result<Selection, Self::Error>;
    fn vault_transfer(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn withdraw3(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn usd_class_transfer(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn system_spot_send(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn system_usd_class_transfer(
        payload: &Payload,
        context: &Self,
    ) -> Result<Selection, Self::Error>;
    fn cdeposit(payload: &[u64; 5], context: &Self) -> Result<Selection, Self::Error>;
    fn hip3_deploy(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn send_asset(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn system_send_asset(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn send_to_evm_with_data(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn user_outcome(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn agent_send_asset(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn hip3_liquidator_transfer(
        payload: &Payload,
        context: &Self,
    ) -> Result<Selection, Self::Error>;
    fn activate_outcome_deployer(
        payload: &Payload,
        context: &Self,
    ) -> Result<Selection, Self::Error>;
    fn outcome_deploy(payload: &Payload, context: &Self) -> Result<Selection, Self::Error>;
    fn cdeposit2(payload: &u64, context: &Self) -> Result<Selection, Self::Error>;
}

#[inline(always)]
fn asset<C: KeySelectors>(id: u32, context: &C) -> Result<Selection, C::Error> {
    C::asset(SingleAsset {
        iter: [id].into_iter(),
        context,
    })
}

/// UsdSend uses both endpoints of the default DEX. The set removes
/// the duplicate. Keep both inputs to the collector as seen at 0x2bdb694.
#[inline(always)]
fn usd_keys() -> Selection {
    let endpoints = Some(0usize).into_iter().chain(Some(0));
    std::iter::once(AdmissionKey::Token(0))
        .chain(endpoints.map(AdmissionKey::Dex))
        .collect()
}

impl<V> Action<Payload, V> {
    /// The inner action of a MultiSig supplies the entire selection.
    #[inline(never)]
    pub fn select_keys<C: KeySelectors>(&self, context: &C) -> Result<Selection, C::Error> {
        use Action::*;
        match self {
            Noop(_)
            | ApproveAgent3(_)
            | ClaimRewards(_)
            | CreateSubAccount(_)
            | EvmRawTx(_)
            | ForceIncreaseEpoch(_)
            | LinkStakingUser(_)
            | RegisterReferrer(_)
            | RegisterValidator(_)
            | CValidator(_)
            | ScheduleCancel(_)
            | SetDisplayName(_)
            | VoteGlobal(_)
            | ValidatorL1Vote(_)
            | ValidatorL1Stream(_)
            | ValidatorL1Status(_)
            | ValidatorL1UpdateReferenceOracle(_)
            | SetGlobal(_)
            | SetReferrer(_)
            | SpotDeploy(_)
            | SpotUser(_)
            | SignValidatorSetUpdate(_)
            | SubAccountModify(_)
            | SubAccountSpotTransfer(_)
            | TokenDelegate(_)
            | ValidatorSignWithdrawal(_)
            | VoteEthDeposit(_)
            | VoteEthFinalizedValidatorSetUpdate(_)
            | VoteEthFinalizedWithdrawal(_)
            | GovPropose(_)
            | GovVote(_)
            | ConvertToMultiSigUser(_)
            | ApproveBuilderFee(_)
            | StartFeeTrial(_)
            | SystemBole(_)
            | DeployerSendToEvmForFrozenUser(_)
            | CSigner(_)
            | CWithdraw(_)
            | CUserModify(_)
            | ReassessFees(_)
            | EvmUserModify(_)
            | ReserveRequestWeight(_)
            | FinalizeEvmContract(_)
            | SystemApproveBuilderFee(_)
            | AgentEnableDexAbstraction(_)
            | UserDexAbstraction(_)
            | Bole(_)
            | UserPortfolioMargin(_)
            | UserSetAbstraction(_)
            | AgentSetAbstraction(_)
            | GossipPriorityBid(_)
            | L1ValidatorVoteBridgeDeposit(_)
            | AuthorizeAqav2Role(_)
            | StakingLinkDisableTradingUser(_)
            | VoteL1Hash(_)
            | VoteAbciDigest(_) => Ok(Selection::new()),
            BatchModify(payload) => C::batch_modify(payload, context),
            Cancel(payload) => C::cancel(payload, context),
            CancelByCloid(payload) => C::cancel_by_cloid(payload, context),
            CreateVault(payload) => C::create_vault(payload, context),
            Liquidate(payload) => C::liquidate(payload, context),
            NetChildVaultPositions(payload) => C::net_child_vault_positions(payload, context),
            SpotSend(payload) => C::spot_send(payload, context),
            SubAccountTransfer(payload) => C::sub_account_transfer(payload, context),
            VaultDistribute(payload) => C::vault_distribute(payload, context),
            VaultModify(payload) => C::vault_modify(payload, context),
            VaultTransfer(payload) => C::vault_transfer(payload, context),
            Withdraw3(payload) => C::withdraw3(payload, context),
            UsdClassTransfer(payload) => C::usd_class_transfer(payload, context),
            SystemSpotSend(payload) => C::system_spot_send(payload, context),
            SystemUsdClassTransfer(payload) => C::system_usd_class_transfer(payload, context),
            CDeposit(payload) => C::cdeposit(payload, context),
            Hip3Deploy(payload) => C::hip3_deploy(payload, context),
            SendAsset(payload) => C::send_asset(payload, context),
            SystemSendAsset(payload) => C::system_send_asset(payload, context),
            SendToEvmWithData(payload) => C::send_to_evm_with_data(payload, context),
            UserOutcome(payload) => C::user_outcome(payload, context),
            AgentSendAsset(payload) => C::agent_send_asset(payload, context),
            Hip3LiquidatorTransfer(payload) => C::hip3_liquidator_transfer(payload, context),
            ActivateOutcomeDeployer(payload) => C::activate_outcome_deployer(payload, context),
            OutcomeDeploy(payload) => C::outcome_deploy(payload, context),
            CDeposit2(payload) => C::cdeposit2(payload, context),

            Order(rows) => C::orders((rows.0.iter(), context)),
            Modify(row) => asset(
                u32::from_le_bytes(row.prefix[56..60].try_into().unwrap()),
                context,
            ),
            TwapCancel((_, id)) => asset(*id, context),
            TwapOrder(row) => asset(
                u32::from_le_bytes(row.prefix[72..76].try_into().unwrap()),
                context,
            ),
            UpdateIsolatedMargin(p) => asset(p[2], context),
            TopUpStrictIsolatedMargin(p) => asset(p[6], context),
            UpdateUserLeverage(p) => asset(p[1], context),
            TrailingStopOrder(p) => asset(p[20], context),
            UsdSend(_) => Ok(usd_keys()),
            MultiSig(nested) => nested.inner.select_keys(context),
        }
    }
}
