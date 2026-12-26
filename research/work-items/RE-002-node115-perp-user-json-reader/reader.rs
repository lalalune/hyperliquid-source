// The app, scalar, map and record definitions come from the two MIT
// comparison harnesses listed in verify.py. This file adds the join.
mod votes {
    use super::*;
    #[derive(De)]
    pub struct MarginTableId(pub std::num::NonZeroU32);
}

#[derive(De, Default)]
pub struct DailyScaledVlmsWrapper(DailyScaledVlms);

#[cfg(neg_positions)]
#[derive(De, Default)]
pub struct PositionMapWrapper(PositionMap);

#[derive(De)]
#[serde(rename = "UserState")]
pub struct PerpUserState {
    #[serde(default)]
    pub u: Ntli,
    #[cfg(not(neg_positions))]
    #[serde(default)]
    pub p: PositionMap,
    #[cfg(neg_positions)]
    #[serde(default)]
    pub p: PositionMapWrapper,
    #[cfg(not(any(neg_daily, neg_positions)))]
    #[serde(default)]
    pub D: DailyScaledVlmsWrapper,
    #[cfg(any(neg_daily, neg_positions))]
    #[serde(default)]
    pub D: DailyScaledVlms,
    #[cfg(not(neg_time))]
    #[serde(default)]
    pub l: Time,
    #[cfg(neg_time)]
    #[serde(default)]
    pub l: Option<Time>,
    #[serde(default)]
    pub S: ScaledAndRawVlm,
    #[serde(default)]
    pub r: ScaledVlm,
}

const _: () = assert!(std::mem::size_of::<PerpUserState>() == 120);

#[inline(never)]
fn walk<K, V>(map: BTreeMap<K, V>) {
    for row in map {
        std::hint::black_box(row);
    }
}
