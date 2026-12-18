#[allow(non_snake_case)]
#[derive(Serialize, PartialEq, Default)]
pub struct LiquidationCounters {
    #[serde(skip_serializing_if="omit")]
    t: u64,
    #[serde(skip_serializing_if="omit")]
    s: u64,
    #[serde(skip_serializing_if="omit")]
    c: u64,
    #[serde(skip_serializing_if="omit")]
    u: u64,
    #[serde(skip_serializing_if="omit")]
    l: u64,
}
