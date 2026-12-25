//! Per-user record of the locus state (`UserState` with the keys ln, R, C, P, t, no, f, r, a, s).
use super::*;
#[derive(De, Clone, Copy, Default)] pub struct UsdcRoughNtli(pub i64);
#[derive(De, Clone, Copy)] pub enum StarRestriction { #[serde(rename = "s")] S, #[serde(rename = "v")] V }
#[derive(De, Clone, Copy, Default)] #[serde(rename_all = "camelCase")] pub enum SubDeployerVariant { #[default] RegisterAndAssociateNamedOutcomeFromTemplate, RegisterQuestionFromTemplate, RegisterStandaloneOutcomeFromTemplate, SettleOutcome, SettleQuestion }
#[allow(non_snake_case)] #[derive(De, Default)] #[serde(default, rename = "UserState")] pub struct LocusUserState {
    pub ln: Nonce, pub R: u64, pub C: UsdcRoughNtli, pub P: UsdcRoughNtli, pub t: Time, pub no: u64, pub f: bool, pub r: u64, pub a: SubDeployerVariant, pub s: Option<StarRestriction>,
}
#[cfg(feature = "w_locus")] weight!();
