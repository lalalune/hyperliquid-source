/// Key of the scalar reference-oracle settings (VoteGlobalAction TT.s), written as its camelCase variant name.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum ScalarKind {
    UsdtUsdcPx,
    NativePx,
}
