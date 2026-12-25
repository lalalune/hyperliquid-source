//! Sequenced user and order tables retain input order. The maps inside a
//! position and the sets beside the user table are sorted independently.
use super::*;

named_record!(UserStates {
    user_to_state: SeqMap<UserState> = "user_to_state",
    users_with_positions: BTreeSet<User> = "users_with_positions",
    check_all_users_for_liquidatables: bool = "check_all_users_for_liquidatables",
    asset_to_oi_szi: BTreeMap<u64, Signed> = "asset_to_oi_szi",
    open_order_tracker: OpenOrderTracker = "open_order_tracker",
    ar: BTreeSet<User> = "ar",
});

named_record!(UserState {
    balance: Signed = "u" or Signed(0),
    positions: PositionMap = "p" or PositionMap::default(),
    daily: BTreeMap<Day, AddCross> = "D" or BTreeMap::new(),
    last_time: DateTime = "l" or epoch(),
    volume: ScaledAndRaw = "S" or ScaledAndRaw::default(),
    r: u64 = "r" or 0,
});

named_record!(#[derive(Default)] ScaledAndRaw {
    scaled: u64 = "s" or 0,
    raw: u64 = "r" or 0,
});

named_record!(AddCross {
    add: u64 = "a" or 0,
    cross: u64 = "c" or 0,
});

named_record!(#[derive(Default)] PositionMap {
    positions: BTreeMap<u64, Position> = "p" or BTreeMap::new(),
    open: u64 = "n" or 0,
});

const TWENTY: NonZeroU32 = NonZeroU32::new(20).unwrap();

named_record!(Position {
    size: Signed = "s" or Signed(0),
    leverage: Leverage = "l" or Leverage::Cross(RawLeverage(TWENTY)),
    table: TableId = "M" or TableId(TWENTY),
    funding: Funding = "f" or Funding::default(),
    entry: u64 = "e" or 0,
});

named_record!(#[derive(Default)] Funding {
    all_time: Signed = "a" or Signed(0),
    since_open: Signed = "o" or Signed(0),
    since_change: Signed = "c" or Signed(0),
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Leverage {
    Cross(RawLeverage),
    Isolated(Isolated),
}

named_record!(Isolated {
    leverage: RawLeverage = "l",
    raw_usd: Signed = "u",
});

impl Value for Leverage {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        match variant(c, byte)? {
            "C" => Ok(Self::Cross(RawLeverage::read(c, None)?)),
            "I" => Ok(Self::Isolated(Isolated::read(c, None)?)),
            _ => Err(GuardError::UnknownVariant),
        }
    }
}

impl Encode for Leverage {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::Cross(n) => w.record([("C", n)]),
            Self::Isolated(i) => w.record([("I", i)]),
        }
    }
}

named_record!(OpenOrderTracker {
    user_to_data: SeqMap<UserOrders> = "user_to_data",
});

named_record!(UserOrders {
    e: u64 = "e" or 0,
    assets: SeqMap<AssetOrders, u64> = "a" or SeqMap(Vec::new()),
});

named_record!(AssetOrders {
    notionals: (u64, u64) = "n" or (0, 0),
    sizes: (u64, u64) = "s" or (0, 0),
    position: Signed = "P" or Signed(0),
    price: Px = "p",
    leverage: RawLeverage = "l",
});
