//! action-wire visitor types whose dyn serde::de::Expected vtables node #115 keeps.
use core::fmt;
use serde_core::de::{Expected, Visitor};

macro_rules! visitor {
    ($t:ident, $s:literal, $f:ident) => {
        pub struct $t;
        impl<'de> Visitor<'de> for $t {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str($s)
            }
        }
        #[inline(never)]
        pub fn $f() -> &'static dyn Expected {
            &$t
        }
    };
}
visitor!(V0, "enum DelayedActionBroadcaster", expected_0);
visitor!(V1, "enum GasAuctionChange", expected_1);
visitor!(V2, "enum GasAuctionName", expected_2);
visitor!(V3, "enum ValidatorL1VoteAction", expected_3);
visitor!(V4, "enum VoteGlobalAction", expected_4);
visitor!(V5, "struct ActionDelayer", expected_5);
visitor!(V6, "struct ActionTracker", expected_6);
visitor!(V7, "struct AgentSendAssetAction", expected_7);
visitor!(V8, "struct AgentSetAbstractionAction", expected_8);
visitor!(V9, "struct ApproveAgentAction3", expected_9);
visitor!(V10, "struct ApproveBuilderFeeAction", expected_10);
visitor!(V11, "struct AuthorizeAqav2RoleAction", expected_11);
visitor!(V12, "struct BatchModifyAction", expected_12);
visitor!(V13, "struct BoleAction", expected_13);
visitor!(V14, "struct CUserModifyAction", expected_14);
visitor!(V15, "struct CancelAction", expected_15);
visitor!(V16, "struct CancelByCloidAction", expected_16);
visitor!(V17, "struct ConvertToMultiSigUserAction", expected_17);
visitor!(V18, "struct CreateVaultAction", expected_18);
visitor!(V19, "struct DelayedAction", expected_19);
visitor!(V20, "struct DelayedActionId", expected_20);
visitor!(V21, "struct EvmRawTxAction", expected_21);
visitor!(V22, "struct GasAuctionChangeParams", expected_22);
visitor!(V23, "struct ModifyAction", expected_23);
visitor!(V24, "struct MultiSigAction", expected_24);
visitor!(V25, "struct MultiSigPayload", expected_25);
visitor!(V26, "struct NetChildVaultPositionsAction", expected_26);
visitor!(V27, "struct OrderAction", expected_27);
visitor!(V28, "struct OutcomeDeployAction", expected_28);
visitor!(V29, "struct RegisterTemplateArgs", expected_29);
visitor!(V30, "struct RegisterTemplateGroupArgs", expected_30);
visitor!(V31, "struct RegisterTokensAndOutcomeArgs", expected_31);
visitor!(V32, "struct RegisterTokensAndQuestionArgs", expected_32);
visitor!(V33, "struct ReserveRequestWeightAction", expected_33);
visitor!(V34, "struct ScheduleCancelAction", expected_34);
visitor!(V35, "struct SendAssetAction", expected_35);
visitor!(V36, "struct SendToEvmWithDataAction", expected_36);
visitor!(V37, "struct SetDisplayNameAction", expected_37);
visitor!(V38, "struct SetGlobalAction", expected_38);
visitor!(V39, "struct SetReferrerAction", expected_39);
visitor!(V40, "struct SettleOutcomeArgs", expected_40);
visitor!(V41, "struct SettleQuestionArgs", expected_41);
visitor!(V42, "struct SignValidatorSetUpdateAction", expected_42);
visitor!(V43, "struct SpotSendAction", expected_43);
visitor!(V44, "struct SystemApproveBuilderFeeAction", expected_44);
visitor!(V45, "struct SystemBoleAction", expected_45);
visitor!(V46, "struct SystemSendAssetAction", expected_46);
visitor!(V47, "struct SystemSpotSendAction", expected_47);
visitor!(V48, "struct SystemUsdClassTransferAction", expected_48);
visitor!(V49, "struct TwapCancelAction", expected_49);
visitor!(V50, "struct TwapOrderAction", expected_50);
visitor!(V51, "struct UpdateIsolatedMarginAction", expected_51);
visitor!(V52, "struct UsdClassTransferAction", expected_52);
visitor!(V53, "struct UsdSendAction", expected_53);
visitor!(V54, "struct UserDexAbstractionAction", expected_54);
visitor!(V55, "struct UserPortfolioMarginAction", expected_55);
visitor!(V56, "struct UserSetAbstractionAction", expected_56);
visitor!(V57, "struct VoteAbciDigestAction", expected_57);
visitor!(V58, "struct VoteEthFinalizedValidatorSetUpdateAction", expected_58);
visitor!(V59, "struct VoteGlobalVaultModification", expected_59);
visitor!(V60, "struct VoteL1HashAction", expected_60);
visitor!(V61, "struct WithdrawAction3", expected_61);
visitor!(V62, "struct variant CValidatorAction::ChangeProfile", expected_62);
visitor!(V63, "struct variant CValidatorAction::Register", expected_63);
visitor!(V64, "struct variant OutcomeDeployOperation::ChangeOutcomeDescription", expected_64);
visitor!(V65, "struct variant OutcomeDeployOperation::ChangeQuestionDescription", expected_65);
visitor!(V66, "struct variant OutcomeDeployOperation::RegisterAndAssociateNamedOutcome", expected_66);
visitor!(V67, "struct variant OutcomeDeployOperation::RegisterAndAssociateNamedOutcomeFromTemplate", expected_67);
visitor!(V68, "struct variant OutcomeDeployOperation::RegisterQuestionFromTemplate", expected_68);
visitor!(V69, "struct variant SetBole::Adl", expected_69);
visitor!(V70, "struct variant SetBole::BackstopLiquidatorTokenParams", expected_70);
visitor!(V71, "struct variant SetBole::RateLimit", expected_71);
visitor!(V72, "struct variant SetBole::Reserve", expected_72);
visitor!(V73, "struct variant SetBole::ResetIndex", expected_73);
visitor!(V74, "struct variant SetBole::TestnetAction", expected_74);
visitor!(V75, "struct variant SetGossipPriority::Params", expected_75);
visitor!(V76, "struct variant SetUsdcEvmContract::Link", expected_76);
visitor!(V77, "struct variant SetUsdcRouting::PreferCctp", expected_77);
visitor!(V78, "struct variant ValidatorL1VoteAction::ModifyAqav2", expected_78);
visitor!(V79, "struct variant VoteGlobalAction::CValidator", expected_79);
visitor!(V80, "struct variant VoteGlobalAction::EnableQuoteToken", expected_80);
visitor!(V81, "struct variant VoteGlobalAction::HaltPerpTrading", expected_81);
visitor!(V82, "struct variant VoteGlobalAction::ModifyCStakingChangeSignerDelays", expected_82);
visitor!(V83, "struct variant VoteGlobalAction::ModifyCStakingPeriods", expected_83);
visitor!(V84, "struct variant VoteGlobalAction::ModifyNonCirculatingSupply", expected_84);
visitor!(V85, "struct variant VoteGlobalAction::ModifyReferrer", expected_85);
visitor!(V86, "struct variant VoteGlobalAction::SetAqav2InterestEnabled", expected_86);
visitor!(V87, "struct variant VoteGlobalAction::SetCoreWriterActionEnabled", expected_87);
visitor!(V88, "struct variant VoteGlobalAction::SetEvmBlockDuration", expected_88);
visitor!(V89, "struct variant VoteGlobalAction::SetEvmPrecompileEnabled", expected_89);
visitor!(V90, "struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration", expected_90);
visitor!(V91, "struct variant VoteGlobalAction::SetHardPolicy", expected_91);
visitor!(V92, "struct variant VoteGlobalAction::SetHip3BackstopLiquidatorParams", expected_92);
visitor!(V93, "struct variant VoteGlobalAction::SetL1HashAdditionalRequirements", expected_93);
visitor!(V94, "struct variant VoteGlobalAction::SetOutcomeConstants", expected_94);
visitor!(V95, "struct variant VoteGlobalAction::SetOutcomeFeeScale", expected_95);
visitor!(V96, "struct variant VoteGlobalAction::SetPerpDexDailyPxRange", expected_96);
visitor!(V97, "struct variant VoteGlobalAction::SetPerpDexMaxNUsersWithPositions", expected_97);
visitor!(V98, "struct variant VoteGlobalAction::SetPerpDexOpenInterestCap", expected_98);
visitor!(V99, "struct variant VoteGlobalAction::SetPerpDexOpenInterestSzCapPerPerp", expected_99);
visitor!(V100, "struct variant VoteGlobalAction::SetPerpDexTransferLimits", expected_100);
visitor!(V101, "struct variant VoteGlobalAction::SetReferenceOracleConfig", expected_101);
visitor!(V102, "struct variant VoteGlobalAction::SetReserveAccumulator", expected_102);
visitor!(V103, "struct variant VoteGlobalAction::UnjailSigner", expected_103);
visitor!(V104, "tuple variant ValidatorL1VoteAction::AllowHip3GrowthMode", expected_104);
visitor!(V105, "tuple variant ValidatorL1VoteAction::CanonicalTokenDeployer", expected_105);
visitor!(V106, "tuple variant ValidatorL1VoteAction::DisablePerpDex", expected_106);
visitor!(V107, "tuple variant ValidatorL1VoteAction::QuarantineUser", expected_107);
visitor!(V108, "tuple variant VoteGlobalAction::CancelUserOrders", expected_108);
visitor!(V109, "tuple variant VoteGlobalAction::DeployGasAuctionChange", expected_109);
visitor!(V110, "tuple variant VoteGlobalAction::DisableCValidator", expected_110);
visitor!(V111, "tuple variant VoteGlobalAction::DisableNodeIp", expected_111);
visitor!(V112, "tuple variant VoteGlobalAction::ModifyBroadcaster", expected_112);
visitor!(V113, "tuple variant VoteGlobalAction::QuarantineUser", expected_113);
visitor!(V114, "tuple variant VoteGlobalAction::SetMaxOiPerSecond", expected_114);
visitor!(V115, "tuple variant VoteGlobalAction::UserCanLiquidate", expected_115);
visitor!(V116, "tuple variant VoteGlobalAction::UserIsUnrewarded", expected_116);
visitor!(V117, "unit struct AgentEnableDexAbstractionAction", expected_117);
visitor!(V118, "unit struct NoopAction", expected_118);

fn main() {
    let all: [fn() -> &'static dyn Expected; 119] = [expected_0, expected_1, expected_2, expected_3, expected_4, expected_5, expected_6, expected_7, expected_8, expected_9, expected_10, expected_11, expected_12, expected_13, expected_14, expected_15, expected_16, expected_17, expected_18, expected_19, expected_20, expected_21, expected_22, expected_23, expected_24, expected_25, expected_26, expected_27, expected_28, expected_29, expected_30, expected_31, expected_32, expected_33, expected_34, expected_35, expected_36, expected_37, expected_38, expected_39, expected_40, expected_41, expected_42, expected_43, expected_44, expected_45, expected_46, expected_47, expected_48, expected_49, expected_50, expected_51, expected_52, expected_53, expected_54, expected_55, expected_56, expected_57, expected_58, expected_59, expected_60, expected_61, expected_62, expected_63, expected_64, expected_65, expected_66, expected_67, expected_68, expected_69, expected_70, expected_71, expected_72, expected_73, expected_74, expected_75, expected_76, expected_77, expected_78, expected_79, expected_80, expected_81, expected_82, expected_83, expected_84, expected_85, expected_86, expected_87, expected_88, expected_89, expected_90, expected_91, expected_92, expected_93, expected_94, expected_95, expected_96, expected_97, expected_98, expected_99, expected_100, expected_101, expected_102, expected_103, expected_104, expected_105, expected_106, expected_107, expected_108, expected_109, expected_110, expected_111, expected_112, expected_113, expected_114, expected_115, expected_116, expected_117, expected_118];
    for f in all {
        let e = std::hint::black_box(f)();
        println!("{}", format_args!("{}", Wrap(e)));
    }
}

struct Wrap(&'static dyn Expected);

impl fmt::Display for Wrap {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.fmt(f)
    }
}
