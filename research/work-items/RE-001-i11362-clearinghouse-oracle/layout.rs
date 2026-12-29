// Appended in scratch to the unmodified exchange clone modules.
// Keep a distinct type so the earlier reconstruction remains testable.
use oracle_hip3::{
    Clearinghouse, MidToSpotOracleEmaTracker, Oracle, OracleKindMap, OraclePx, PxEmaTracker,
    ReferenceOracle, ReferenceOracleKey,
};
use std::mem::{offset_of, size_of};

#[derive(Clone)]
struct ObservedOracle {
    pxs2: Vec<OracleKindMap<OraclePx>>,
    err_dur_guard: small::ErrDurGuard,
    ror: ReferenceOracle,
    msoe: MidToSpotOracleEmaTracker,
    lmpe: L1Map<exch::Perp, PxEmaTracker>,
    psro: L1Map<exch::Perp, exch::Spot>,
    pmpo: L1Map<exch::Perp, Px>,
    pmep: L1Map<exch::Perp, Px>,
    mpcg: L1Map<ReferenceOracleKey, small::ErrDurGuard>,
}

macro_rules! positions {
    ($ty:ty) => {
        [
            offset_of!($ty, pxs2),
            offset_of!($ty, err_dur_guard),
            offset_of!($ty, ror),
            offset_of!($ty, msoe.e),
            offset_of!($ty, msoe.g),
            offset_of!($ty, lmpe),
            offset_of!($ty, psro),
            offset_of!($ty, pmpo),
            offset_of!($ty, pmep),
            offset_of!($ty, mpcg),
        ]
    };
}

fn main() {
    assert_eq!(size_of::<Clearinghouse>(), 0x510);
    assert_eq!(offset_of!(Clearinghouse, oracle), 0x148);
    assert_eq!(size_of::<Oracle>(), 0x1b0);
    assert_eq!(size_of::<ObservedOracle>(), size_of::<Oracle>());
    assert_eq!(size_of::<OracleKindMap<OraclePx>>(), 96);
    assert_eq!(size_of::<OraclePx>(), 32);
    assert_eq!(offset_of!(OraclePx, p), 0);
    assert_eq!(offset_of!(OraclePx, d), 8);
    assert_eq!(offset_of!(OraclePx, u), 16);
    let old = positions!(Oracle);
    let corrected = positions!(ObservedOracle);
    println!("old {old:x?}");
    println!("observed {corrected:x?}");
    assert_eq!(
        old,
        [0, 0x190, 0x18, 0xd0, 0xf0, 0xb0, 0x150, 0x110, 0x130, 0x170]
    );
    assert_eq!(
        corrected,
        [0, 0x190, 0x18, 0xb0, 0xd0, 0xf0, 0x110, 0x130, 0x150, 0x170]
    );
}
