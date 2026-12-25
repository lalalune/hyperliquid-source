//! Small types with a module of their own, so that their one-element readers share a codegen unit with `serde_core::de::value`.
use super::*;
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)] pub struct Token(pub u64);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)] pub struct BoleToken(pub usize);
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)] pub struct Nonce(pub u64);
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] #[serde(rename_all = "camelCase")] pub enum ReferenceOracleScalar { UsdtUsdcPx, NativePx }
#[derive(De)] #[serde(rename_all = "snake_case")] pub enum VoteChoice { Yes, No, Abstain }
#[derive(De)] pub struct Vote { pub choice: VoteChoice, pub weight: VoteWeight }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct Pdi(pub usize);
#[derive(De, PartialEq, Eq, PartialOrd, Ord)] pub struct TokenName(pub String);
use {book::AddCrossScaledVlm, exch::{Date, RawVlm, ScaledVlm}};
#[derive(De, Default)] pub struct ScaledAndRawVlm { #[serde(default)] pub s: ScaledVlm, #[serde(default)] pub r: RawVlm }
#[derive(De, Default)] pub struct DailyScaledVlms(pub L1Map<Date, AddCrossScaledVlm>);
