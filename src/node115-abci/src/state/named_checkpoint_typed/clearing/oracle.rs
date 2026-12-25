//! Named oracle order differs from the in-memory offsets of its map fields.
use super::*;

named_record!(Oracle {
    prices: Vec<[OraclePx; 3]> = "pxs2",
    err_dur_guard: ErrorGuard = "err_dur_guard",
    reference: ReferenceOracle = "ror",
    msoe: MidToSpot = "msoe",
    lmpe: BTreeMap<u64, DeterministicEma> = "lmpe",
    psro: BTreeMap<u64, u64> = "psro",
    pmpo: BTreeMap<u64, Px> = "pmpo",
    pmep: BTreeMap<u64, Px> = "pmep",
    mpcg: BTreeMap<ReferenceKey, ErrorGuard> = "mpcg",
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrorGuard(pub ErrDurGuard);

impl Value for ErrorGuard {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        record(c, byte).map(Self)
    }
}

impl Encode for ErrorGuard {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.encode(w)
    }
}

named_record!(MidToSpot {
    ema: BTreeMap<u64, DeterministicEma> = "e",
    guard: ErrorGuard = "g",
});

named_record!(ReferenceOracle {
    medians: BTreeMap<ReferenceKey, Median> = "ktm",
    user_times: BTreeMap<User, DateTime> = "utl",
    configs: Configs = "roc",
    pxdg: BTreeMap<ReferenceKey, ErrorGuard> = "pxdg" or BTreeMap::new(),
});

text_enum!(Special {
    UsdtUsdcPx = "usdtUsdcPx",
    NativePx = "nativePx",
});

text_enum!(OracleKind {
    Spot = "Spot",
    Mark = "Mark",
    ExternalPerp = "ExternalPerp",
});

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ReferenceKey {
    Special(Special),
    Perp(u64, OracleKind),
}

impl Value for ReferenceKey {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        match variant(c, byte)? {
            "s" => Ok(Self::Special(Special::read(c, None)?)),
            "p" => {
                let (id, kind) = Value::read(c, None)?;
                Ok(Self::Perp(id, kind))
            }
            _ => Err(GuardError::UnknownVariant),
        }
    }
}

impl Encode for ReferenceKey {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::Special(kind) => w.record([("s", kind)]),
            Self::Perp(id, kind) => w.record([("p", &(*id, *kind))]),
        }
    }
}

named_record!(Median {
    values: BTreeMap<User, LatestPrice> = "v",
    median: Option<Px> = "m",
    bucket: BucketGuard = "b",
});

named_record!(LatestPrice {
    time: DateTime = "t",
    price: Px = "v",
});

named_record!(Configs {
    default: Config = "d",
    changes: BTreeMap<ReferenceKey, ConfigChange> = "kto",
});

text_enum!(ReferenceMode {
    Enable = "e",
    Auto = "a",
    Disable = "d",
});

named_record!(Config {
    mode: ReferenceMode = "m",
    n: u64 = "n",
    r: Float = "r",
    k: bool = "k" or false,
    c: bool = "c" or false,
});

// The first three options write nil. The last two are absent for None,
// but a present false is distinct from the missing key.
named_record!(ConfigChange {
    mode: Option<ReferenceMode> = "m",
    n: Option<u64> = "n",
    r: Option<Float> = "r",
    k: Option<bool> = "k" or None,
    c: Option<bool> = "c" or None,
});
