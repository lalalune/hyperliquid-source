
/// Info-api response views over amounts (packet RE-002-node115-part-vendored-crates-14-info-views-3).
pub mod amount_views {
    use super::*;
    pub use amount::AmountView;
    fn is_false(b: &bool) -> bool { !*b }
    #[derive(Ser)] #[serde(rename_all = "camelCase")]
    pub struct SpotBalanceView { pub coin: String, #[serde(skip_serializing_if = "Option::is_none")] pub token: Option<u64>, pub total: AmountView, pub hold: AmountView, pub entry_ntl: AmountView }
    #[derive(Ser)] #[serde(rename_all = "camelCase")]
    pub struct SpotClearinghouseStateView {
        #[serde(skip_serializing_if = "is_false")] pub portfolio_margin_enabled: bool,
        pub balances: Vec<SpotBalanceView>,
        #[serde(skip_serializing_if = "Option::is_none")] pub portfolio_margin_ratio: Option<AmountView>,
        #[serde(skip_serializing_if = "Option::is_none")] pub token_to_portfolio_borrow_ratio: Option<L1Map<u64, AmountView>>,
        #[serde(skip_serializing_if = "Option::is_none")] pub token_to_portfolio_supply_ratio: Option<L1Map<u64, AmountView>>,
        #[serde(skip_serializing_if = "Option::is_none")] pub token_to_available_after_maintenance: Option<L1Map<u64, AmountView>>,
    }
    #[derive(Ser)] #[serde(rename_all = "camelCase")]
    pub struct ActiveAssetDataView { pub user: H160, pub coin: String, pub max_trade_szs: (AmountView, AmountView), pub available_to_trade: (AmountView, AmountView), pub mark_px: AmountView }
    #[derive(Ser)] #[serde(rename_all = "camelCase")]
    pub struct PerpDexLimitsView { pub total_oi_cap: AmountView, pub coin_to_oi_cap: L1Map<String, AmountView> }
    fn display<T: std::fmt::Display, S: serde::Serializer>(x: &T, s: S) -> Result<S::Ok, S::Error> { s.collect_str(x) }
    #[derive(Ser)] pub struct DisplayedView { #[serde(serialize_with = "display")] pub oid: u64 }
    fn json<T: Ser>() { std::hint::black_box((|x: &T| serde_json::to_vec(x)) as fn(&T) -> serde_json::Result<Vec<u8>>); }
    pub fn run() { json::<SpotClearinghouseStateView>(); json::<ActiveAssetDataView>(); json::<PerpDexLimitsView>(); json::<DisplayedView>(); }
}
