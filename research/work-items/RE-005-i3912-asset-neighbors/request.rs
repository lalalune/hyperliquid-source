/// Five buffered fields at 0x46ada30 and 0x46ae060 in node #115.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAssetRequest {
    pub coin: UnvalidatedString,
    pub sz_decimals: u8,
    pub oracle_px: Unvalidated<DecimalString>,
    pub margin_table_id: Unvalidated<MarginTableId>,
    pub only_isolated: bool,
}
