#[derive(Deserialize)]
pub struct Time(std::num::NonZeroI32, u32, u32);
#[derive(Deserialize)]
pub struct LatestValue {
    t: Time,
    v: std::num::NonZeroU64,
}
#[derive(Deserialize)]
pub struct MedianStreamTracker {
    v: SmallMap<[u8; 20], LatestValue>,
    b: (u64, std::num::NonZeroU64),
    #[serde(default)]
    m: Option<std::num::NonZeroU64>,
}
#[derive(Deserialize)]
pub struct ErrDurGuard {
    err_duration: f64,
    first_err_time: Option<Time>,
    last_err_time: Option<Time>,
}
#[derive(Deserialize)]
pub struct ReferenceOracle {
    ktm: SmallMap<ReferenceOracleKey, MedianStreamTracker>,
    utl: SmallMap<[u8; 20], Time>,
    roc: ReferenceOracleConfigs,
    #[serde(default = "empty")]
    pxdg: SmallMap<ReferenceOracleKey, ErrDurGuard>,
}
