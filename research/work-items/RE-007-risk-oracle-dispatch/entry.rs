fn read(wire: &[u8]) -> Result<state::oracle_hip3::Oracle, rmp_serde::decode::Error> {
    rmp_serde::from_slice(wire)
}
use state::*;
fn main() {
    std::hint::black_box(read as fn(_) -> _);
    std::hint::black_box(
        <rmp_serde::decode::Error as serde::de::Error>::invalid_length
            as fn(usize, &dyn serde::de::Expected) -> _,
    );
    use oracle_hip3::ReferenceOracleKey;
    use std::collections::btree_map::IntoIter;
    std::hint::black_box(IntoIter::<User, Time>::next as *const ());
    std::hint::black_box(
        IntoIter::<ReferenceOracleKey, trackers::ReferenceOracleConfigChange>::next as *const (),
    );
    std::hint::black_box(IntoIter::<exch::Perp, Px>::next as *const ());
    #[cfg(extra)]
    {
        std::hint::black_box(IntoIter::<exch::Perp, small::DeterministicEma>::next as *const ());
        std::hint::black_box(IntoIter::<exch::Perp, oracle_hip3::PxEmaTracker>::next as *const ());
        std::hint::black_box(IntoIter::<exch::Perp, exch::Spot>::next as *const ());
        std::hint::black_box(IntoIter::<ReferenceOracleKey, small::ErrDurGuard>::next as *const ());
        std::hint::black_box(IntoIter::<CValidator, small::LatestValue<Px>>::next as *const ());
    }
}
