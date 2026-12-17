//! Typed #115 dispatch at the call boundaries of the three exchange switches.
//!
//! P and V stand for an opaque payload and a VoteGlobal payload. Only fields
//! observed here are projected. These are in-memory inputs, never wire bytes.
//! Aligned Result<Ok, Error> + temporary-lifetime form for RE-010-node115-dispatch-switches-aligned.
use std::time::Duration;

pub type Key = [u8; 20];

/// The first argument to the order and batch methods is a pointer to
/// the vector header. A slice would pass a different pair of registers.
#[repr(transparent)]
pub struct Rows<T>(pub Vec<T>);

#[repr(C)]
pub struct OrderRow {
    pub prefix: [u8; 54],
    pub flag: bool,
    pub tail: u8,
}
#[repr(C)]
pub struct Modification {
    pub prefix: [u8; 78],
    pub flag: bool,
    pub tail: u8,
}
#[repr(C)]
pub struct TwapRequest {
    pub prefix: [u8; 77],
    pub flag: bool,
}
#[repr(C)]
pub struct Nested<P, V> {
    pub prefix: [u64; 3],
    pub inner: Box<Action<P, V>>,
}

/// The clock returns the monotonic reading. The recorder consumes end first.
/// This interface leaves external calls explicit, including any unwind.
pub trait Timing {
    type Reply;
    fn feature(id: u32) -> bool;
    fn clock(id: i32) -> Duration;
    fn record(end: &Duration, start: &Duration);
}
// Keep the timing branch in the same match body as the table lookup.
// A separate generic begin() produced two switch tables on rustc 1.95.
macro_rules! start {
    ($clock:ty, $force:expr, $index:expr) => {{
        let id = $index;
        if !($force != 0 || matches!(id, 0 | 2 | 3 | 4 | 12 | 14)) || <$clock>::feature(50) {
            Some(<$clock>::clock(1))
        } else {
            None
        }
    }};
}
#[inline(always)]
fn finish<C: Timing>(start: Option<Duration>) {
    if let Some(t) = start {
        let now = C::clock(1);
        // Materialize the start copy after reading the end, as at 0x2bdb188.
        C::record(&now, &{ t });
    }
}

/// Each entry has its own callee. Keep no-argument, borrowed, and
/// scalar-by-value paths distinct, including the two-word calls.
macro_rules! handlers {
    ($($index:literal $variant:ident($payload:ty) => $method:ident($($arg:ident:$ty:ty),*)
       |$binding:ident| ($($load:expr),*)),+ $(,)?) => {
        pub enum Action<P, V> {
            $($variant($payload)),+
        }

        impl<P, V> Action<P, V> {
            #[inline]
            pub fn index(&self) -> u8 {
                match self { $(Self::$variant(_) => $index),+ }
            }
        }

        pub trait Central<P, V>: Timing {
            $(fn $method(&mut self, user: &Key, $($arg:$ty),*) -> Self::Reply;)+
        }

        /// 0x2bda7c0. The result stays live while the latency sample is recorded.
        #[inline(never)]
        pub fn central<P, V, C: Central<P, V>>(
            ctx: &mut C, user: &Key, action: &Action<P, V>,
        ) -> C::Reply {
            let start = start!(C, 0, action.index());
            let result = match action {
                $(Action::$variant($binding) => ctx.$method(user, $($load),*)),+
            };
            finish::<C>(start);
            result
        }
    };
}

handlers! {
     0 Noop(()) => noop() |_unused| (),
     1 ApproveAgent3(P) => approve_agent3(arg0: &P) |v| (v),
     2 BatchModify(Rows<Modification>) => batch_modify(arg0: &Rows<Modification>) |v| (v),
     3 Cancel(P) => cancel(arg0: &P) |v| (v),
     4 CancelByCloid(P) => cancel_by_cloid(arg0: &P) |v| (v),
     5 ClaimRewards(()) => claim_rewards() |_unused| (),
     6 CreateSubAccount(P) => create_sub_account(arg0: &P) |v| (v),
     7 CreateVault(P) => create_vault(arg0: &P) |v| (v),
     8 EvmRawTx(P) => evm_raw_tx(arg0: &P) |v| (v),
     9 ForceIncreaseEpoch(P) => force_increase_epoch(arg0: &P) |v| (v),
    10 Liquidate(P) => liquidate(arg0: &P) |v| (v),
    11 LinkStakingUser(P) => link_staking_user(arg0: &P) |v| (v),
    12 Modify(Modification) => modify(arg0: &Modification) |v| (v),
    13 NetChildVaultPositions(P) => net_child_vault_positions(arg0: &P) |v| (v),
    14 Order(Rows<OrderRow>) => order(arg0: &Rows<OrderRow>) |v| (v),
    15 RegisterReferrer(P) => register_referrer(arg0: &P) |v| (v),
    16 RegisterValidator(P) => register_validator(arg0: &P) |v| (v),
    17 CValidator(P) => cvalidator(arg0: &P) |v| (v),
    18 ScheduleCancel([u64; 2]) => schedule_cancel(arg0: u64, arg1: u64) |v| (v[0], v[1]),
    19 SetDisplayName(P) => set_display_name(arg0: &P) |v| (v),
    20 VoteGlobal(V) => vote_global(arg0: &V) |v| (v),
    21 ValidatorL1Vote(P) => validator_l1_vote(arg0: &P) |v| (v),
    22 ValidatorL1Stream([u64; 3]) => validator_l1_stream(arg0: u64, arg1: u64) |v| (v[1], v[2]),
    23 ValidatorL1Status(P) => validator_l1_status(arg0: &P) |v| (v),
    24 ValidatorL1UpdateReferenceOracle(P) => validator_l1_update_reference_oracle(arg0: &P) |v| (v),
    25 SetGlobal(P) => set_global(arg0: &P) |v| (v),
    26 SetReferrer(P) => set_referrer(arg0: &P) |v| (v),
    27 SpotDeploy(P) => spot_deploy(arg0: &P) |v| (v),
    28 SpotUser(u32) => spot_user(arg0: u32) |v| (*v),
    29 SpotSend(P) => spot_send(arg0: &P) |v| (v),
    30 SignValidatorSetUpdate(P) => sign_validator_set_update(arg0: &P) |v| (v),
    31 SubAccountModify(P) => sub_account_modify(arg0: &P) |v| (v),
    32 SubAccountTransfer(P) => sub_account_transfer(arg0: &P) |v| (v),
    33 SubAccountSpotTransfer(P) => sub_account_spot_transfer(arg0: &P) |v| (v),
    34 TokenDelegate(P) => token_delegate(arg0: &P) |v| (v),
    35 TwapCancel((u64,u32)) => twap_cancel(arg0: u64, arg1: u32) |v| (v.0, v.1),
    36 TwapOrder(TwapRequest) => twap_order(arg0: &TwapRequest) |v| (v),
    37 UpdateIsolatedMargin(P) => update_isolated_margin(arg0: &P) |v| (v),
    38 TopUpStrictIsolatedMargin(P) => top_up_strict_isolated_margin(arg0: &P) |v| (v),
    39 UpdateUserLeverage(P) => update_user_leverage(arg0: &P) |v| (v),
    40 UsdSend(P) => usd_send(arg0: &P) |v| (v),
    41 ValidatorSignWithdrawal(P) => validator_sign_withdrawal(arg0: &P) |v| (v),
    42 VaultDistribute(P) => vault_distribute(arg0: &P) |v| (v),
    43 VaultModify([u8; 22]) => vault_modify(arg0: &[u8; 22]) |v| (v),
    44 VaultTransfer(P) => vault_transfer(arg0: &P) |v| (v),
    45 VoteEthDeposit(P) => vote_eth_deposit(arg0: &P) |v| (v),
    46 VoteEthFinalizedValidatorSetUpdate(P) => vote_eth_finalized_validator_set_update(arg0: &P) |v| (v),
    47 VoteEthFinalizedWithdrawal(P) => vote_eth_finalized_withdrawal(arg0: &P) |v| (v),
    48 Withdraw3(P) => withdraw3(arg0: &P) |v| (v),
    49 GovPropose(P) => gov_propose(arg0: &P) |v| (v),
    50 GovVote(P) => gov_vote(arg0: &P) |v| (v),
    51 UsdClassTransfer(P) => usd_class_transfer(arg0: &P) |v| (v),
    52 MultiSig(Nested<P, V>) => multi_sig(arg0: &Nested<P, V>) |v| (v),
    53 ConvertToMultiSigUser(P) => convert_to_multi_sig_user(arg0: &P) |v| (v),
    54 ApproveBuilderFee(P) => approve_builder_fee(arg0: &P) |v| (v),
    55 StartFeeTrial(P) => start_fee_trial(arg0: &P) |v| (v),
    56 SystemBole(P) => system_bole(arg0: &P) |v| (v),
    57 SystemSpotSend(P) => system_spot_send(arg0: &P) |v| (v),
    58 DeployerSendToEvmForFrozenUser(P) => deployer_send_to_evm_for_frozen_user(arg0: &P) |v| (v),
    59 SystemUsdClassTransfer(P) => system_usd_class_transfer(arg0: &P) |v| (v),
    60 CSigner(P) => csigner(arg0: &P) |v| (v),
    61 CWithdraw([u64; 5]) => cwithdraw(arg0: u64) |v| (v[4]),
    62 CDeposit([u64; 5]) => cdeposit(arg0: &[u64; 5]) |v| (v),
    63 CUserModify(P) => cuser_modify(arg0: &P) |v| (v),
    64 ReassessFees(()) => reassess_fees() |_unused| (),
    65 EvmUserModify(u32) => evm_user_modify(arg0: u32) |v| (*v),
    66 ReserveRequestWeight(P) => reserve_request_weight(arg0: &P) |v| (v),
    67 FinalizeEvmContract(P) => finalize_evm_contract(arg0: &P) |v| (v),
    68 Hip3Deploy(P) => hip3_deploy(arg0: &P) |v| (v),
    69 SendAsset(P) => send_asset(arg0: &P) |v| (v),
    70 SystemApproveBuilderFee(P) => system_approve_builder_fee(arg0: &P) |v| (v),
    71 SystemSendAsset(P) => system_send_asset(arg0: &P) |v| (v),
    72 AgentEnableDexAbstraction(()) => agent_enable_dex_abstraction() |_unused| (),
    73 UserDexAbstraction(P) => user_dex_abstraction(arg0: &P) |v| (v),
    74 Bole(P) => bole(arg0: &P) |v| (v),
    75 SendToEvmWithData(P) => send_to_evm_with_data(arg0: &P) |v| (v),
    76 UserPortfolioMargin(P) => user_portfolio_margin(arg0: &P) |v| (v),
    77 UserSetAbstraction(P) => user_set_abstraction(arg0: &P) |v| (v),
    78 AgentSetAbstraction(u32) => agent_set_abstraction(arg0: u32) |v| (*v),
    79 UserOutcome(P) => user_outcome(arg0: &P) |v| (v),
    80 GossipPriorityBid(P) => gossip_priority_bid(arg0: &P) |v| (v),
    81 AgentSendAsset(P) => agent_send_asset(arg0: &P) |v| (v),
    82 Hip3LiquidatorTransfer(P) => hip3_liquidator_transfer(arg0: &P) |v| (v),
    83 L1ValidatorVoteBridgeDeposit(P) => l1_validator_vote_bridge_deposit(arg0: &P) |v| (v),
    84 AuthorizeAqav2Role(P) => authorize_aqav2_role(arg0: &P) |v| (v),
    85 StakingLinkDisableTradingUser(P) => staking_link_disable_trading_user(arg0: &P) |v| (v),
    86 VoteL1Hash(P) => vote_l1_hash(arg0: &P) |v| (v),
    87 VoteAbciDigest(P) => vote_abci_digest(arg0: &P) |v| (v),
    88 ActivateOutcomeDeployer(P) => activate_outcome_deployer(arg0: &P) |v| (v),
    89 TrailingStopOrder(P) => trailing_stop_order(arg0: &P) |v| (v),
    90 OutcomeDeploy(P) => outcome_deploy(arg0: &P) |v| (v),
    91 CDeposit2(u64) => cdeposit2(arg0: &u64) |v| (v),
}

/// Context for the two inner dispatchers. Implementors supply the actual
/// exchange operations. The switches own guard order and result conversion.
pub trait Inner<P, V>: Timing<Reply = Result<Self::Ok, Self::Error>> {
    type Ok;
    type Error;
    fn mode(&self) -> u8;
    fn send_enabled(&self) -> bool;
    fn mode_error() -> Self::Error;
    fn disabled() -> Self::Error;
    fn amount_error(amount: u64) -> Self::Error;
    fn ok() -> Self::Ok;
    fn approve_agent3(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn batch_modify(payload: &Rows<Modification>, user: Key, ctx: &mut Self) -> Self::Reply;
    fn cancel(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn cancel_by_cloid(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn claim_rewards(&mut self, user: &Key) -> Result<(), Self::Error>;
    fn create_sub_account(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn create_vault(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn evm_raw_tx(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn force_increase_epoch(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn liquidate(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn link_staking_user(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn modify(payload: &Modification, user: Key, ctx: &mut Self) -> Self::Reply;
    fn net_child_vault_positions(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn order(payload: &Rows<OrderRow>, user: Key, ctx: &mut Self) -> Self::Reply;
    fn register_referrer(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn register_validator(&mut self, user: &Key, payload: &P) -> Result<(), Self::Error>;
    fn cvalidator(&mut self, user: &Key, payload: &P) -> Result<(), Self::Error>;
    fn schedule_cancel(payload: &[u64; 2], user: Key, ctx: &mut Self) -> Self::Reply;
    fn set_display_name(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn vote_global(payload: &V, user: Key, ctx: &mut Self) -> Self::Reply;
    fn validator_l1_vote(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn validator_l1_stream(payload: &[u64; 3], user: &Key, ctx: &mut Self) -> Self::Reply;
    fn validator_l1_status(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn validator_l1_update_reference_oracle(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn set_global(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn set_referrer(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn spot_deploy(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    // Unlike the timed wrapper (0x55fa608), the direct path at
    // 0x2bdc70c zero-extends only the byte at tag + 8.
    fn spot_user_byte(payload: u32, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn spot_user(payload: &u32, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn spot_send(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn sign_validator_set_update(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn sub_account_modify(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn sub_account_transfer(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn sub_account_spot_transfer(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn token_delegate(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn twap_cancel(payload: &(u64, u32), user: Key, ctx: &mut Self) -> Self::Reply;
    fn twap_order(payload: &TwapRequest, user: Key, ctx: &mut Self) -> Self::Reply;
    fn update_isolated_margin(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn top_up_strict_isolated_margin(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn update_user_leverage(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn usd_send(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn validator_sign_withdrawal(&mut self, user: Key, payload: &P) -> Result<(), Self::Error>;
    fn vault_distribute(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn vault_modify(&mut self, user: &Key, payload: [u8; 22]) -> Result<(), Self::Error>;
    fn vault_transfer(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn vote_eth_deposit(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn vote_eth_finalized_validator_set_update(
        payload: &P,
        user: Key,
        ctx: &mut Self,
    ) -> Self::Reply;
    fn vote_eth_finalized_withdrawal(&mut self, user: Key, payload: &P) -> Result<(), Self::Error>;
    fn withdraw3(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn gov_propose(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn gov_vote(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn usd_class_transfer(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn convert_to_multi_sig_user(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn approve_builder_fee(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn start_fee_trial(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn system_bole(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn system_spot_send(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn deployer_send_to_evm_for_frozen_user(payload: &P, user: &Key, ctx: &mut Self)
        -> Self::Reply;
    fn system_usd_class_transfer(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn csigner(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn cwithdraw(&mut self, user: &Key, payload: u64) -> Result<(), Self::Error>;
    fn cdeposit(&mut self, user: &Key, payload: u64) -> Result<(), Self::Error>;
    fn cuser_modify(&mut self, user: Key, payload: &P);
    fn reassess_fees(&mut self, payload: &[u32; 3]);
    fn evm_user_modify(payload: &u32, user: Key, ctx: &mut Self) -> Self::Reply;
    fn reserve_request_weight(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn finalize_evm_contract(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn hip3_deploy(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn send_asset(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn system_approve_builder_fee(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn system_send_asset(&mut self, user: &Key, payload: &P) -> Result<(), Self::Error>;
    fn agent_enable_dex_abstraction(
        payload: &Action<P, V>,
        user: Key,
        ctx: &mut Self,
    ) -> Self::Reply;
    fn user_dex_abstraction(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn bole(&mut self, user: Key, payload: &P) -> Result<(), Self::Error>;
    fn send_to_evm_with_data(&mut self, user: &Key, payload: &P) -> Result<(), Self::Error>;
    fn user_portfolio_margin(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn user_set_abstraction(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn agent_set_abstraction(payload: &u32, user: Key, ctx: &mut Self) -> Self::Reply;
    fn user_outcome(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn gossip_priority_bid(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn agent_send_asset(&mut self, user: &Key, payload: &P) -> Result<(), Self::Error>;
    fn hip3_liquidator_transfer(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn l1_validator_vote_bridge_deposit(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn authorize_aqav2_role(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn staking_link_disable_trading_user(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn vote_l1_hash(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn vote_abci_digest(payload: &P, user: &Key, ctx: &mut Self) -> Self::Reply;
    fn activate_outcome_deployer(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn trailing_stop_order(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
    fn outcome_deploy(payload: &P, user: Key, ctx: &mut Self) -> Self::Reply;
}

// Both copies pass these twelve bytes by address (0x5ff7b8 / 0x924f14).
const REASSESS: [u32; 3] = [0xf6401a, 0, 0];

// Expand the two copies at their entry points. Both recurse, but only
// 0x55f99b0 recomputes a separate byte index for the nested call.
macro_rules! delegate {
    ($c:ident, $u:ident, $a:ident, $timed:literal) => {{
        #[inline(always)]
        fn body<P, V, C: Inner<P, V>>(
            c: &mut C,
            u: &Key,
            a: &Action<P, V>,
        ) -> Result<C::Ok, C::Error> {
            const TIMED: bool = $timed;
            match a {
            Action::Noop(_) => Ok(C::ok()),
            Action::ApproveAgent3(v) => C::approve_agent3(v, *u, c),
            Action::BatchModify(v) => C::batch_modify(v, *u, c),
            Action::Cancel(v) => C::cancel(v, *u, c),
            Action::CancelByCloid(v) => C::cancel_by_cloid(v, *u, c),
            Action::ClaimRewards(_) => c.claim_rewards(u).map(|()| C::ok()),
            Action::CreateSubAccount(v) => C::create_sub_account(v, *u, c),
            Action::CreateVault(v) => C::create_vault(v, *u, c),
            Action::EvmRawTx(v) => C::evm_raw_tx(v, *u, c),
            Action::ForceIncreaseEpoch(v) => C::force_increase_epoch(v, u, c),
            Action::Liquidate(v) => C::liquidate(v, u, c),
            Action::LinkStakingUser(v) => C::link_staking_user(v, u, c),
            Action::Modify(v) => C::modify(v, *u, c),
            Action::NetChildVaultPositions(v) => C::net_child_vault_positions(v, *u, c),
            Action::Order(v) => C::order(v, *u, c),
            Action::RegisterReferrer(v) => C::register_referrer(v, *u, c),
            Action::RegisterValidator(v) => c.register_validator(u, v).map(|()| C::ok()),
            Action::CValidator(v) => c.cvalidator(u, v).map(|()| C::ok()),
            Action::ScheduleCancel(v) => C::schedule_cancel(v, *u, c),
            Action::SetDisplayName(v) => C::set_display_name(v, *u, c),
            Action::VoteGlobal(v) => C::vote_global(v, *u, c),
            Action::ValidatorL1Vote(v) => C::validator_l1_vote(v, *u, c),
            Action::ValidatorL1Stream(v) => C::validator_l1_stream(v, u, c),
            Action::ValidatorL1Status(v) => C::validator_l1_status(v, u, c),
            Action::ValidatorL1UpdateReferenceOracle(v) => {
                C::validator_l1_update_reference_oracle(v, *u, c)
            }
            Action::SetGlobal(v) => C::set_global(v, *u, c),
            Action::SetReferrer(v) => C::set_referrer(v, *u, c),
            Action::SpotDeploy(v) => C::spot_deploy(v, *u, c),
            Action::SpotUser(v) => {
                if TIMED {
                    C::spot_user(v, u, c)
                } else {
                    C::spot_user_byte(*v & 0xff, u, c)
                }
            }
            Action::SpotSend(v) => C::spot_send(v, *u, c),
            Action::SignValidatorSetUpdate(v) => C::sign_validator_set_update(v, *u, c),
            Action::SubAccountModify(v) => C::sub_account_modify(v, *u, c),
            Action::SubAccountTransfer(v) => C::sub_account_transfer(v, u, c),
            Action::SubAccountSpotTransfer(v) => C::sub_account_spot_transfer(v, *u, c),
            Action::TokenDelegate(v) => C::token_delegate(v, *u, c),
            Action::TwapCancel(v) => C::twap_cancel(v, *u, c),
            Action::TwapOrder(v) => C::twap_order(v, *u, c),
            Action::UpdateIsolatedMargin(v) => C::update_isolated_margin(v, u, c),
            Action::TopUpStrictIsolatedMargin(v) => C::top_up_strict_isolated_margin(v, *u, c),
            Action::UpdateUserLeverage(v) => C::update_user_leverage(v, u, c),
            Action::UsdSend(v) => C::usd_send(v, *u, c),
            Action::ValidatorSignWithdrawal(v) => {
                let user = *u;
                c.validator_sign_withdrawal(user, v).map(|()| C::ok())
            }
            Action::VaultDistribute(v) => C::vault_distribute(v, *u, c),
            Action::VaultModify(v) => c.vault_modify(u, *v).map(|()| C::ok()),
            Action::VaultTransfer(v) => C::vault_transfer(v, *u, c),
            Action::VoteEthDeposit(v) => C::vote_eth_deposit(v, *u, c),
            Action::VoteEthFinalizedValidatorSetUpdate(v) => {
                C::vote_eth_finalized_validator_set_update(v, *u, c)
            }
            Action::VoteEthFinalizedWithdrawal(v) => {
                let user = *u;
                c.vote_eth_finalized_withdrawal(user, v).map(|()| C::ok())
            }
            Action::Withdraw3(v) => C::withdraw3(v, *u, c),
            Action::GovPropose(v) => C::gov_propose(v, u, c),
            Action::GovVote(v) => C::gov_vote(v, *u, c),
            Action::UsdClassTransfer(v) => C::usd_class_transfer(v, *u, c),
            Action::MultiSig(v) => {
                if TIMED {
                    timed(c, 0, v.inner.index(), &v.inner, u)
                } else {
                    direct(v, u, c)
                }
            }
            Action::ConvertToMultiSigUser(v) => C::convert_to_multi_sig_user(v, *u, c),
            Action::ApproveBuilderFee(v) => C::approve_builder_fee(v, *u, c),
            Action::StartFeeTrial(v) => C::start_fee_trial(v, *u, c),
            Action::SystemBole(v) => C::system_bole(v, *u, c),
            Action::SystemSpotSend(v) => C::system_spot_send(v, *u, c),
            Action::DeployerSendToEvmForFrozenUser(v) => {
                C::deployer_send_to_evm_for_frozen_user(v, u, c)
            }
            Action::SystemUsdClassTransfer(v) => C::system_usd_class_transfer(v, u, c),
            Action::CSigner(v) => C::csigner(v, u, c),
            Action::CWithdraw(v) => {
                if v[4] < 0x0ccc_cccc_cccc_cccc {
                    c.cwithdraw(u, v[4])?;
                    Ok(C::ok())
                } else {
                    Err(C::amount_error(v[4]))
                }
            }
            Action::CDeposit(v) => c.cdeposit(u, v[4]).map(|()| C::ok()),
            Action::CUserModify(v) => {
                let user = *u;
                (if c.mode() == 3 {
                    Err(C::mode_error())
                } else {
                    c.cuser_modify(user, v);
                    Ok(())
                })
                .map(|()| C::ok())
            }
            Action::ReassessFees(_) => (if c.mode() == 3 {
                Err(C::mode_error())
            } else {
                c.reassess_fees(&REASSESS);
                Ok(())
            })
            .map(|()| C::ok()),
            Action::EvmUserModify(v) => C::evm_user_modify(v, *u, c),
            Action::ReserveRequestWeight(v) => C::reserve_request_weight(v, *u, c),
            Action::FinalizeEvmContract(v) => C::finalize_evm_contract(v, u, c),
            Action::Hip3Deploy(v) => C::hip3_deploy(v, *u, c),
            Action::SendAsset(v) => C::send_asset(v, *u, c),
            Action::SystemApproveBuilderFee(v) => C::system_approve_builder_fee(v, *u, c),
            Action::SystemSendAsset(v) => c.system_send_asset(u, v).map(|()| C::ok()),
            Action::AgentEnableDexAbstraction(_) => C::agent_enable_dex_abstraction(a, *u, c),
            Action::UserDexAbstraction(v) => C::user_dex_abstraction(v, u, c),
            Action::Bole(v) => {
                let user = *u;
                c.bole(user, v).map(|()| C::ok())
            }
            Action::SendToEvmWithData(v) => send_to_evm_with_data_guarded(c, u, v),
            Action::UserPortfolioMargin(v) => C::user_portfolio_margin(v, u, c),
            Action::UserSetAbstraction(v) => C::user_set_abstraction(v, u, c),
            Action::AgentSetAbstraction(v) => C::agent_set_abstraction(v, *u, c),
            Action::UserOutcome(v) => C::user_outcome(v, *u, c),
            Action::GossipPriorityBid(v) => C::gossip_priority_bid(v, *u, c),
            Action::AgentSendAsset(v) => c.agent_send_asset(u, v).map(|()| C::ok()),
            Action::Hip3LiquidatorTransfer(v) => C::hip3_liquidator_transfer(v, *u, c),
            Action::L1ValidatorVoteBridgeDeposit(v) => C::l1_validator_vote_bridge_deposit(v, u, c),
            Action::AuthorizeAqav2Role(v) => C::authorize_aqav2_role(v, *u, c),
            Action::StakingLinkDisableTradingUser(v) => {
                C::staking_link_disable_trading_user(v, u, c)
            }
            Action::VoteL1Hash(v) => C::vote_l1_hash(v, u, c),
            Action::VoteAbciDigest(v) => C::vote_abci_digest(v, u, c),
            Action::ActivateOutcomeDeployer(v) => C::activate_outcome_deployer(v, *u, c),
            Action::TrailingStopOrder(v) => C::trailing_stop_order(v, *u, c),
            Action::OutcomeDeploy(v) => C::outcome_deploy(v, *u, c),
            Action::CDeposit2(v) => c.cdeposit(u, *v).map(|()| C::ok()),
            }
        }
        body($c, $u, $a)
    }};
}

#[inline(always)]
fn send_to_evm_with_data_guarded<P, V, C: Inner<P, V>>(
    c: &mut C,
    u: &Key,
    v: &P,
) -> Result<C::Ok, C::Error> {
    if c.send_enabled() {
        c.send_to_evm_with_data(u, v)?;
        Ok(C::ok())
    } else {
        Err(C::disabled())
    }
}

/// 0x2bdbaa0. This is the function called by the outer MultiSig wrapper.
#[inline(never)]
pub fn direct<P, V, C: Inner<P, V>>(m: &Nested<P, V>, u: &Key, c: &mut C) -> C::Reply {
    let a = &*m.inner;
    let start = start!(C, 0, a.index());
    let out = delegate!(c, u, a, false);
    finish::<C>(start);
    out
}

/// 0x55f99b0. Only the first activation uses the supplied force and index.
/// Each nested activation starts its own clock and records before its parent.
#[inline(never)]
pub fn timed<P, V, C: Inner<P, V>>(
    c: &mut C,
    force: u8,
    index: u8,
    a: &Action<P, V>,
    u: &Key,
) -> C::Reply {
    let start = start!(C, force, index);
    let out = delegate!(c, u, a, true);
    finish::<C>(start);
    out
}
