//! Settings and identifiers that the exchange state shares with the global votes.
use super::*;
type Un<T> = Unvalidated<T>;

#[derive(Clone)] pub enum Side { D, U }
#[derive(Clone)] pub enum MarginMode { Normal, NoCross, StrictIsolated }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct MarginTableId(pub std::num::NonZeroU32);
#[derive(Clone)] pub enum LiquidatorMode { Enable, Exclude, Disable }
#[derive(Clone)] pub enum Hip3CrossMarginTradingMode { Disabled, ReduceOnly, Enabled }
#[derive(Clone)] pub enum ReferenceOracleMode { Enable, Auto, Disable }
#[derive(Clone)] pub struct EvmEscrowLimits { pub n: Un<u64>, pub m: Un<std::num::NonZeroU64> }
/// One value for each of the two sides.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)] pub struct SideMap<T>(pub [T; 2]);
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)] pub struct TemplateId(pub String);
#[derive(Clone, Copy)] pub enum KeywordHint { DateTime, Date, String, ShortString, HlPerp, UInt, UDecimal }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum OutcomeSubDeployerActionVariant { RegisterAndAssociateNamedOutcomeFromTemplate, RegisterQuestionFromTemplate, RegisterStandaloneOutcomeFromTemplate, SettleOutcome, SettleQuestion }
