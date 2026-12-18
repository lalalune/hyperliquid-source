#[allow(non_snake_case)]
#[derive(Serialize, PartialEq, Default)]
pub struct AbstractionCounters {
    #[serde(skip_serializing_if="omit")]
    p: u64,
    #[serde(skip_serializing_if="omit")]
    m: u64,
    #[serde(skip_serializing_if="omit")]
    l: u64,
    #[serde(skip_serializing_if="omit")]
    L: u64,
    #[serde(skip_serializing_if="omit")]
    M: LiquidationCounters,
    #[serde(skip_serializing_if="omit")]
    b: LiquidationCounters,
    #[serde(skip_serializing_if="omit")]
    c: LiquidationCounters,
    #[serde(skip_serializing_if="omit")]
    s: Stamp,
    #[serde(skip_serializing_if="omit")]
    t: Stamp,
}
