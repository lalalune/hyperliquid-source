/// How an order came to exist.
#[derive(Ser, Clone, Copy, Default, PartialEq)] pub enum OrderDescription {
    #[default] #[serde(rename = "l")] Limit, #[serde(rename = "m")] Market,
    #[serde(rename = "T")] TakeProfitMarket, #[serde(rename = "t")] TakeProfitLimit,
    #[serde(rename = "S")] StopMarket, #[serde(rename = "s")] StopLimit,
    #[serde(rename = "v")] CloseForVaultWithdrawal, #[serde(rename = "d")] SpotDustConversion,
    #[serde(rename = "b")] BorrowLendLiquidation, #[serde(rename = "w")] TwapSlice(TwapId), #[serde(rename = "z")] TrailingStopMarket,
}
/// Parent, child and sibling orders of a grouped order.
#[derive(Ser, Default, PartialEq, Clone)] pub struct Relationships { #[serde(rename = "c", skip_serializing_if = "is_default")] pub children: Vec<Oid>, #[serde(rename = "p", skip_serializing_if = "is_default")] pub parent: Option<Oid>, #[serde(rename = "s", skip_serializing_if = "is_default")] pub sibling: Option<Oid> }
