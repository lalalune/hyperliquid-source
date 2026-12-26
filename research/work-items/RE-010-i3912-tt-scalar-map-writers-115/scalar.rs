
/// Key of the scalar map of `VoteGlobalAction::TT`. #115 writes it as a unit variant of `ReferenceOracleScalar`
/// (name at 0x5f6df4, 21 bytes): index 0 `usdtUsdcPx` (0x5f68df), index 1 `nativePx` (0x4596a0).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ReferenceOracleScalar {
    UsdtUsdcPx,
    NativePx,
}
