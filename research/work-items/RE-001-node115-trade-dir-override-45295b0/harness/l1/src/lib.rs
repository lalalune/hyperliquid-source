#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Bid,
    Ask,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeUserAction {
    SplitOutcome,
    MergeOutcome,
    NegateOutcome,
    MergeQuestion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TradeDirOverride {
    Na,
    LiquidatedCross(Side),
    LiquidatedIsolated(Side),
    Settlement,
    AutoDeleveraging,
    NetChildVaultPositions,
    FallbackVariant6,
    SpotDustConversion,
    BoleBackstopLiquidation,
    BolePartialLiquidation,
    OutcomeUserAction(OutcomeUserAction),
}

impl TradeDirOverride {
    #[inline(never)]
    pub fn to_dir_string(self, default_dir: &str) -> String {
        match self {
            Self::Na | Self::FallbackVariant6 => default_dir.to_string(),
            Self::LiquidatedCross(side) => {
                let s = if side == Side::Bid { "Long" } else { "Short" };
                format!("Liquidated Cross {s}")
            }
            Self::LiquidatedIsolated(side) => {
                let s = if side == Side::Bid { "Long" } else { "Short" };
                format!("Liquidated Isolated {s}")
            }
            Self::Settlement => "Settlement".to_string(),
            Self::AutoDeleveraging => "Auto-Deleveraging".to_string(),
            Self::NetChildVaultPositions => "Net Child Vaults".to_string(),
            Self::SpotDustConversion => "Spot Dust Conversion".to_string(),
            Self::BoleBackstopLiquidation => "Backstop Borrow Liquidation".to_string(),
            Self::BolePartialLiquidation => "Partial Borrow Liquidation".to_string(),
            Self::OutcomeUserAction(action) => match action {
                OutcomeUserAction::SplitOutcome => "Split Outcome".to_string(),
                OutcomeUserAction::MergeOutcome => "Merge Outcome".to_string(),
                OutcomeUserAction::NegateOutcome => "Negate Outcome".to_string(),
                OutcomeUserAction::MergeQuestion => "Merge Question".to_string(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_variants_clone_default_dir() {
        assert_eq!(TradeDirOverride::Na.to_dir_string("Open Long"), "Open Long");
        assert_eq!(TradeDirOverride::Na.to_dir_string(""), "");
        assert_eq!(
            TradeDirOverride::FallbackVariant6.to_dir_string("Close Short"),
            "Close Short"
        );
        assert_eq!(TradeDirOverride::FallbackVariant6.to_dir_string(""), "");
    }

    #[test]
    fn liquidation_variants_format_side() {
        assert_eq!(
            TradeDirOverride::LiquidatedCross(Side::Bid).to_dir_string("ignored"),
            "Liquidated Cross Long"
        );
        assert_eq!(
            TradeDirOverride::LiquidatedCross(Side::Ask).to_dir_string("ignored"),
            "Liquidated Cross Short"
        );
        assert_eq!(
            TradeDirOverride::LiquidatedIsolated(Side::Bid).to_dir_string("ignored"),
            "Liquidated Isolated Long"
        );
        assert_eq!(
            TradeDirOverride::LiquidatedIsolated(Side::Ask).to_dir_string("ignored"),
            "Liquidated Isolated Short"
        );
    }

    #[test]
    fn fixed_and_outcome_override_strings() {
        assert_eq!(TradeDirOverride::Settlement.to_dir_string(""), "Settlement");
        assert_eq!(
            TradeDirOverride::AutoDeleveraging.to_dir_string(""),
            "Auto-Deleveraging"
        );
        assert_eq!(
            TradeDirOverride::NetChildVaultPositions.to_dir_string(""),
            "Net Child Vaults"
        );
        assert_eq!(
            TradeDirOverride::SpotDustConversion.to_dir_string(""),
            "Spot Dust Conversion"
        );
        assert_eq!(
            TradeDirOverride::BoleBackstopLiquidation.to_dir_string(""),
            "Backstop Borrow Liquidation"
        );
        assert_eq!(
            TradeDirOverride::BolePartialLiquidation.to_dir_string(""),
            "Partial Borrow Liquidation"
        );
        assert_eq!(
            TradeDirOverride::OutcomeUserAction(OutcomeUserAction::SplitOutcome).to_dir_string(""),
            "Split Outcome"
        );
        assert_eq!(
            TradeDirOverride::OutcomeUserAction(OutcomeUserAction::MergeOutcome).to_dir_string(""),
            "Merge Outcome"
        );
        assert_eq!(
            TradeDirOverride::OutcomeUserAction(OutcomeUserAction::NegateOutcome).to_dir_string(""),
            "Negate Outcome"
        );
        assert_eq!(
            TradeDirOverride::OutcomeUserAction(OutcomeUserAction::MergeQuestion).to_dir_string(""),
            "Merge Question"
        );
    }
}
