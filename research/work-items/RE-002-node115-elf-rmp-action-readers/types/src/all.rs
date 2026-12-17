/// Calls a macro with every type.
#[macro_export]
macro_rules! structs {
    ($m:ident) => {
        $m! {
            $crate::action::at_1934080::EvmEscrowLimits;
            $crate::action::at_19968d0::DeployerState;
            $crate::action::at_19b50a0::QuestionSpec;
            $crate::action::at_1a05030::MarginTableSerde;
            $crate::action::at_1a34f80::RegisterAssetRequest2;
            $crate::action::at_1a44d90::EpochState;
            $crate::action::at_1a62250::UserAndNonce;
            $crate::action::at_1a7a660::RawMarginTable;
            $crate::action::at_1afe870::SubAccount;
            $crate::action::at_1b158c0::OrderBuilderInfo;
            $crate::action::at_1b409c0::SubBuilder;
            $crate::action::at_1b88bf0::SettledQuestionSpec;
            $crate::action::at_1b9b820::PendingWithdrawals;
            $crate::action::at_1bafad0::BoleAction;
            $crate::action::at_1c25cd0::OutcomeSideSpec;
            $crate::action::at_1c49f40::ReceiptWire;
            $crate::action::GossipPriorityGasAuctionChange;
            $crate::action::OutcomeDeployOperation;
            $crate::action::SetBole;
            $crate::action::SetUsdcRouting;
            $crate::action::ValidatorL1VoteAction;
            $crate::action::VoteGlobalAction;
        }
    };
}
