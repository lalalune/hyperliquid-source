use node115_alt_trading_action_serialize::payloads::*;
use node115_alt_trading_action_serialize::types::Chain;
use serde::Serialize;
pub struct U256(pub [u64; 4]);
impl Serialize for U256 {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0; 66];
        let mut bytes = [0; 32];
        for (chunk, limb) in bytes.chunks_exact_mut(8).zip(self.0.iter().rev()) {
            chunk.copy_from_slice(&limb.to_be_bytes());
        }
        node115_alt_trading_action_serialize::hex::serialize_uint(&mut text, &bytes, s)
    }
}
mod arms {
    use node115_alt_trading_action_serialize::types::{
        AddressEncoding, ChainId, EvmBytes, Nonce, Text, Units,
    };
    #[inline(never)]
    fn encode<S: serde::Serializer>(
        output: &mut [u8],
        bytes: &[u8],
        s: S,
    ) -> Result<S::Ok, S::Error> {
        node115_alt_trading_action_serialize::hex::serialize_raw(output, bytes, s)
    }
    pub struct Fixed<const N: usize, const M: usize>(pub [u8; N]);
    pub type Address = Fixed<20, 42>;
    impl<const N: usize, const M: usize> Serialize for Fixed<N, M> {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut text = [0; M];
            encode(&mut text, &self.0, s)
        }
    }
    #[derive(Serialize)]
    pub struct Wei(pub u64);
    use super::*;
    pub struct Stake(pub u64);
    impl Serialize for Stake {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_u64(self.0)
        }
    }
    pub enum Network {
        Local,
        Sandbox,
        Testnet,
        Mainnet,
    }
    impl Serialize for Network {
        #[inline(always)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::Local => s.serialize_unit_variant("Chain", 0, "Local"),
                Self::Sandbox => s.serialize_unit_variant("Chain", 1, "Sandbox"),
                Self::Testnet => s.serialize_unit_variant("Chain", 2, "Testnet"),
                Self::Mainnet => s.serialize_unit_variant("Chain", 3, "Mainnet"),
            }
        }
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    // Optimization companion only. No corresponding Action tag is inferred.
    pub struct Companion {
        pub proof: Signature,
        pub tx: EthTxHash,
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub wei: Wei,
        pub nonce: u64,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct CDepositAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub wei: Wei,
        pub nonce: u64,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct CUserModifyAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub extend_long_term_staking: bool,
        pub nonce: u64,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ConvertToMultiSigUserAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub signers: String,
        pub nonce: u64,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SpotSendAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub destination: Text,
        pub token: Text,
        pub amount: Text,
        pub time: Nonce,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SendAssetAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub destination: Text,
        pub source_dex: Text,
        pub destination_dex: Text,
        pub token: Text,
        pub amount: Text,
        pub from_sub_account: Text,
        pub nonce: Nonce,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct SendToEvmWithDataAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub token: Text,
        pub amount: Text,
        pub source_dex: Text,
        pub destination_recipient: Text,
        pub address_encoding: AddressEncoding,
        pub destination_chain_id: ChainId,
        pub gas_limit: Units,
        pub data: EvmBytes,
        pub nonce: Nonce,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct LinkStakingUserAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub user: Address,
        pub is_finalize: bool,
        pub nonce: Nonce,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct TokenDelegateAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub validator: Address,
        pub wei: Stake,
        pub is_undelegate: bool,
        pub nonce: Nonce,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct UserPortfolioMarginAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub user: Address,
        pub enabled: bool,
        pub nonce: Nonce,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct UserDexAbstractionAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub user: Address,
        pub enabled: bool,
        pub nonce: Nonce,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct StakingLinkDisableTradingUserAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub trading_user: Address,
        pub nonce: Nonce,
    }
    use node115_alt_trading_action_serialize::types::{Abstraction, AgentName};
    pub enum GovChoice {
        Yes,
        No,
        Abstain,
    }
    impl Serialize for GovChoice {
        #[inline(never)]
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::Yes => s.serialize_unit_variant("GovChoice", 0, "yes"),
                Self::No => s.serialize_unit_variant("GovChoice", 1, "no"),
                Self::Abstain => s.serialize_unit_variant("GovChoice", 2, "abstain"),
            }
        }
    }
    #[derive(Serialize)]
    pub struct Signature {
        pub r: U256,
        pub s: U256,
        pub v: u8,
    }
    #[derive(Serialize)]
    pub struct EthTxHash(pub Hash);
    type Hash = Fixed<32, 66>;
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    #[serde(rename = "ApproveAgentAction3")]
    pub struct ApproveAgent3Action {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub agent_address: Address,
        pub agent_name: Option<AgentName>,
        pub nonce: Nonce,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ApproveBuilderFeeAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub max_fee_rate: Text,
        pub builder: Address,
        pub nonce: Nonce,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct GovVoteAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub id: Hash,
        pub choice: GovChoice,
        pub nonce: Nonce,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct UserSetAbstractionAction {
        pub signature_chain_id: U256,
        pub hyperliquid_chain: Network,
        pub user: Address,
        pub abstraction: Abstraction,
        pub nonce: Nonce,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct VoteEthFinalizedWithdrawalAction {
        pub user: Address,
        pub destination: Address,
        pub nonce: Nonce,
        pub usd: Stake,
        pub eth_tx_hash: EthTxHash,
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ValidatorSignWithdrawalAction {
        pub user: Address,
        pub destination: Address,
        pub usd: Stake,
        pub nonce: Nonce,
        pub signature: Signature,
    }
}
use arms::{
    ApproveAgent3Action, ApproveBuilderFeeAction, CDepositAction, CUserModifyAction, Companion,
    ConvertToMultiSigUserAction, GovVoteAction, LinkStakingUserAction, SendAssetAction,
    SendToEvmWithDataAction, SpotSendAction, StakingLinkDisableTradingUserAction,
    TokenDelegateAction, UserDexAbstractionAction, UserPortfolioMarginAction,
    UserSetAbstractionAction, ValidatorSignWithdrawalAction, VoteEthFinalizedWithdrawalAction,
};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    Aux(Aux),
    #[serde(rename = "approveAgent")]
    ApproveAgent3(ApproveAgent3Action),
    ApproveBuilderFee(ApproveBuilderFeeAction),
    GovVote(GovVoteAction),
    UserSetAbstraction(UserSetAbstractionAction),
    #[serde(rename = "VoteEthFinalizedWithdrawalAction")]
    VoteEthFinalizedWithdrawal(VoteEthFinalizedWithdrawalAction),
    #[serde(rename = "ValidatorSignWithdrawalAction")]
    ValidatorSignWithdrawal(ValidatorSignWithdrawalAction),

    StakingLinkDisableTradingUser(StakingLinkDisableTradingUserAction),
    UserDexAbstraction(UserDexAbstractionAction),
    UserPortfolioMargin(UserPortfolioMarginAction),
    TokenDelegate(TokenDelegateAction),
    LinkStakingUser(LinkStakingUserAction),
    SendToEvmWithData(SendToEvmWithDataAction),
    SendAsset(SendAssetAction),
    SpotSend(SpotSendAction),
    Companion(Companion),
    CDeposit(CDepositAction),
    CUserModify(CUserModifyAction),
    ConvertToMultiSigUser(ConvertToMultiSigUserAction),
    UsdSend(UsdSendAction),
    UsdClassTransfer(UsdClassTransferAction),

    SetReferrer(SetReferrerAction),
    CreateSubAccount(CreateSubAccountAction),
    SetDisplayName(SetDisplayNameAction),
    RegisterReferrer(RegisterReferrerAction),
    ScheduleCancel(ScheduleCancelAction),
    VaultTransfer(VaultTransferAction),
    NetChildVaultPositions(NetChildVaultPositionsAction),
    CreateVault(CreateVaultAction),
    Liquidate(LiquidateAction),
}
#[derive(Serialize)]
// Companion uses control inlining. This is not a recovered Action variant.
// Companion field uses exercise different fixed widths and keep shared entries outlined.
pub struct Aux {
    pub tx_hash: arms::EthTxHash,
    pub proof: arms::Signature,
    pub hash: arms::Fixed<32, 66>,
    pub a0: U256,
    pub chain0: Chain,
    pub wei0: u64,
    pub flag0: bool,
    pub a1: U256,
    pub chain1: Chain,
    pub wei1: u64,
    pub flag1: bool,
    pub a2: U256,
    pub chain2: Chain,
    pub wei2: u64,
    pub flag2: bool,
    pub a3: U256,
    pub chain3: Chain,
    pub wei3: u64,
    pub flag3: bool,
    pub a4: U256,
    pub chain4: Chain,
    pub wei4: u64,
    pub flag4: bool,
    pub a5: U256,
    pub chain5: Chain,
    pub wei5: u64,
    pub flag5: bool,
    pub a6: U256,
    pub chain6: Chain,
    pub wei6: u64,
    pub flag6: bool,
    pub a7: U256,
    pub chain7: Chain,
    pub wei7: u64,
    pub flag7: bool,
    pub a8: U256,
    pub chain8: Chain,
    pub wei8: u64,
    pub flag8: bool,
    pub a9: U256,
    pub chain9: Chain,
    pub wei9: u64,
    pub flag9: bool,
    pub a10: U256,
    pub chain10: Chain,
    pub wei10: u64,
    pub flag10: bool,
    pub a11: U256,
    pub chain11: Chain,
    pub wei11: u64,
    pub flag11: bool,
}
fn main() {
    black_box(serde_json::to_vec_pretty::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
