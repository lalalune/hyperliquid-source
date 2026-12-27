#![forbid(unsafe_code)]

use l1::{OutcomeUserAction, Side, TradeDirOverride};
use std::hint::black_box;

fn main() {
    let cases = [
        (TradeDirOverride::Na, "Open Long"),
        (TradeDirOverride::LiquidatedCross(Side::Bid), ""),
        (TradeDirOverride::LiquidatedCross(Side::Ask), ""),
        (TradeDirOverride::LiquidatedIsolated(Side::Bid), ""),
        (TradeDirOverride::LiquidatedIsolated(Side::Ask), ""),
        (TradeDirOverride::Settlement, ""),
        (TradeDirOverride::AutoDeleveraging, ""),
        (TradeDirOverride::NetChildVaultPositions, ""),
        (TradeDirOverride::FallbackVariant6, "Close Short"),
        (TradeDirOverride::SpotDustConversion, ""),
        (TradeDirOverride::BoleBackstopLiquidation, ""),
        (TradeDirOverride::BolePartialLiquidation, ""),
        (TradeDirOverride::OutcomeUserAction(OutcomeUserAction::SplitOutcome), ""),
        (TradeDirOverride::OutcomeUserAction(OutcomeUserAction::MergeOutcome), ""),
        (TradeDirOverride::OutcomeUserAction(OutcomeUserAction::NegateOutcome), ""),
        (TradeDirOverride::OutcomeUserAction(OutcomeUserAction::MergeQuestion), ""),
    ];
    for (dir_override, fallback) in cases {
        black_box(black_box(dir_override).to_dir_string(black_box(fallback)));
    }
}
