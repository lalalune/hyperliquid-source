#![forbid(unsafe_code)]
//! #115 Serde diagnostics only. See RE-008-alt-chain-diagnostics for VA bindings.
//! Each zero-sized type represents a distinct message emitted by Expected::fmt.
use serde_core::de::{Expected, Visitor};
use std::fmt;

macro_rules! messages {
    ($($name:ident = $text:literal;)+) => {
        $(
            struct $name;

            impl Visitor<'_> for $name {
                type Value = ();

                fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                    out.write_str($text)
                }
            }
        )+

        fn diagnostics() -> &'static [(&'static str, &'static dyn Expected)] {
            &[$(($text, &$name)),+]
        }
    };
}

messages! {
    CValidatorAction = "enum CValidatorAction";
    EvmBlockWire = "enum EvmBlockWire";
    NoVoter = "enum NoVoter";
    ProposalCategory = "enum ProposalCategory";
    ReadPrecompileResult = "enum ReadPrecompileResult";
    SignatureTrackerName = "enum SignatureTrackerName";
    StakingLink = "enum StakingLink";
    TxTypeWire = "enum TxTypeWire";
    ValidatorL1VoteAction = "enum ValidatorL1VoteAction";
    VoteChoice = "enum VoteChoice";
    VoteGlobalAction = "enum VoteGlobalAction";
    BlockBodyWire = "struct BlockBodyWire";
    BuildBlockContext = "struct BuildBlockContext";
    CDepositAction = "struct CDepositAction";
    CDepositAction2 = "struct CDepositAction2";
    CStaking = "struct CStaking";
    CValidatorProfile = "struct CValidatorProfile";
    CValidatorStake = "struct CValidatorStake";
    CValidatorStakes = "struct CValidatorStakes";
    CValidatorState = "struct CValidatorState";
    CWithdrawAction = "struct CWithdrawAction";
    CWithdrawal = "struct CWithdrawal";
    Delegation = "struct Delegation";
    Delegations = "struct Delegations";
    DeployerSendToEvmForFrozenUserAction = "struct DeployerSendToEvmForFrozenUserAction";
    EpochDelegation = "struct EpochDelegation";
    EpochState = "struct EpochState";
    EpochTracker = "struct EpochTracker";
    EpochValues = "struct EpochValues";
    EvmContract = "struct EvmContract";
    EvmEscrowLimits = "struct EvmEscrowLimits";
    EvmRawTxAction = "struct EvmRawTxAction";
    EvmState = "struct EvmState";
    EvmTxLookup = "struct EvmTxLookup";
    EvmUserModifyAction = "struct EvmUserModifyAction";
    EvmUserState = "struct EvmUserState";
    FinalizeEvmContractAction = "struct FinalizeEvmContractAction";
    ForceIncreaseEpochAction = "struct ForceIncreaseEpochAction";
    GovProposeAction = "struct GovProposeAction";
    GovVoteAction = "struct GovVoteAction";
    HeartbeatJailingConfig = "struct HeartbeatJailingConfig";
    HyperEvm = "struct HyperEvm";
    L1ToEvmErc20Transfer = "struct L1ToEvmErc20Transfer";
    L1ToEvmNativeTokenTransfer = "struct L1ToEvmNativeTokenTransfer";
    L1VoteStakes = "struct L1VoteStakes";
    LinkStakingUserAction = "struct LinkStakingUserAction";
    MakeQuorumState = "struct MakeQuorumState";
    Mempool = "struct Mempool";
    Proposal = "struct Proposal";
    RawSignatureTracker = "struct RawSignatureTracker";
    ReadPrecompileInput = "struct ReadPrecompileInput";
    ReceiptWire = "struct ReceiptWire";
    RegisterValidatorAction = "struct RegisterValidatorAction";
    RetiredSigner = "struct RetiredSigner";
    SealedBlockWire = "struct SealedBlockWire";
    SealedHeaderWire = "struct SealedHeaderWire";
    SendToEvmData = "struct SendToEvmData";
    SendToEvmWithDataAction = "struct SendToEvmWithDataAction";
    SignValidatorSetUpdateAction = "struct SignValidatorSetUpdateAction";
    SignedAuthorizationWire = "struct SignedAuthorizationWire";
    Staking = "struct Staking";
    StakingLinkDisableTradingUserAction = "struct StakingLinkDisableTradingUserAction";
    StakingLinkTracker = "struct StakingLinkTracker";
    SystemTxWire = "struct SystemTxWire";
    TokenDelegateAction = "struct TokenDelegateAction";
    TxEip1559Wire = "struct TxEip1559Wire";
    TxEip2930Wire = "struct TxEip2930Wire";
    TxEip4844Wire = "struct TxEip4844Wire";
    TxEip7702Wire = "struct TxEip7702Wire";
    TxLegacyWire = "struct TxLegacyWire";
    ValidatorConfig = "struct ValidatorConfig";
    ValidatorHardPolicy = "struct ValidatorHardPolicy";
    ValidatorL1StatusAction = "struct ValidatorL1StatusAction";
    ValidatorL1VoteTracker = "struct ValidatorL1VoteTracker";
    ValidatorState = "struct ValidatorState";
    Vote = "struct Vote";
    CValidatorActionChangeProfile = "struct variant CValidatorAction::ChangeProfile";
    CValidatorActionRegister = "struct variant CValidatorAction::Register";
    ReadPrecompileResultOk = "struct variant ReadPrecompileResult::Ok";
    StakingLinkRequested = "struct variant StakingLink::Requested";
    StakingLinkStakingUser = "struct variant StakingLink::StakingUser";
    StakingLinkTradingUser = "struct variant StakingLink::TradingUser";
    VoteGlobalActionCValidator = "struct variant VoteGlobalAction::CValidator";
    VoteGlobalActionModifyCStakingChangeSignerDelays = "struct variant VoteGlobalAction::ModifyCStakingChangeSignerDelays";
    VoteGlobalActionModifyCStakingPeriods = "struct variant VoteGlobalAction::ModifyCStakingPeriods";
    VoteGlobalActionUnjailSigner = "struct variant VoteGlobalAction::UnjailSigner";
    CSigner = "tuple struct CSigner";
    CValidator = "tuple struct CValidator";
    ColdHardVoter = "tuple struct ColdHardVoter";
    L1Hash = "tuple struct L1Hash";
    L1ValidatorStakes = "tuple struct L1ValidatorStakes";
    NRounds = "tuple struct NRounds";
    Round = "tuple struct Round";
    SignatureTracker = "tuple struct SignatureTracker";
    Validator = "tuple struct Validator";
    VoteTracker = "tuple struct VoteTracker";
    VoteWeight = "tuple struct VoteWeight";
    VoteGlobalActionDisableCValidator = "tuple variant VoteGlobalAction::DisableCValidator";
    VoteGlobalActionDisableNodeIp = "tuple variant VoteGlobalAction::DisableNodeIp";
    ClaimRewardsAction = "unit struct ClaimRewardsAction";
}

// Retain the trait objects through ThinLTO for static comparison.
fn main() {
    std::hint::black_box(diagnostics());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    struct Recorder(Vec<String>, bool);
    impl Write for Recorder {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.0.push(text.to_owned());
            if self.1 {
                Err(fmt::Error)
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn one_unpadded_write_propagates_the_sink_result() {
        assert_eq!(diagnostics().len(), 100);
        for &(name, visitor) in diagnostics() {
            for fail in [true, false] {
                let mut sink = Recorder(Vec::new(), fail);
                assert_eq!(write!(&mut sink, "{visitor:>80.1}").is_err(), fail);
                assert_eq!(sink.0, [name]);
            }
        }
    }
}
