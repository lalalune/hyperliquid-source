// MIT. Layout projection of RE-008-fam-a-order-decoders/state/l/src.
// The probe builds empty collections only. Live order semantics remain unknown.
use super::{IndexMap, L1Map, NonZeroU64};
use std::collections::BTreeSet;

pub type User = [u8; 20];
type Cloid = [u8; 16];
pub struct UserCloidTracker(IndexMap<u64, Cloid, ()>, IndexMap<Cloid, u64>);
struct BuilderShare(User, u64);
struct BuilderInfo(User, u64, Vec<BuilderShare>);
struct Relationships(Vec<u64>, Option<u64>, Option<u64>);
enum Description {
    Limit,
    Market,
    TpMarket,
    TpLimit,
    StopMarket,
    StopLimit,
    Vault,
    Dust,
    Liquidation,
    Twap(u64),
    Trailing,
}
enum Side {
    Bid,
    Ask,
}
enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}
struct Core {
    timestamp: u64,
    size: Option<u64>,
    reduce_only: bool,
    relationships: Relationships,
    description: Description,
    cloid: Option<Cloid>,
    builder: Option<BuilderInfo>,
    side: Side,
    limit: NonZeroU64,
}
pub struct Order {
    prev: Option<usize>,
    next: Option<usize>,
    position_tpsl: bool,
    resting: u64,
    original: u64,
    priority: Option<u32>,
    user: User,
    tif: Option<Tif>,
    core: Core,
    oid: u64,
}
pub enum Entry {
    Vacant(usize),
    Occupied(Order),
}
enum Retrace {
    Pct(u64),
    Price(NonZeroU64),
}
enum Untriggered {
    Trailing(Option<NonZeroU64>, Option<NonZeroU64>, Core, Retrace),
    Trigger(Core, bool, NonZeroU64, bool),
}
// In a 112-byte row, #115 0x452c1b0 tests a vector at +24,
// an L1Map at +56 and drops a 24-byte field at +88 first.
// The intervening eight-byte word and this grouping are hypotheses.
#[repr(C)]
struct Active(u64, L1Map<u64, Untriggered>);
pub struct UserState(BTreeSet<usize>, Vec<u64>, Active);
const _: () = {
    assert!(size_of::<Entry>() == 272);
    assert!(std::mem::offset_of!((User, UserState), 1) == 24);
    assert!(std::mem::offset_of!(Active, 1) == 8);
    assert!(std::mem::offset_of!(UserState, 0) == 64);
    assert!(std::mem::offset_of!(UserState, 1) == 0);
    assert!(std::mem::offset_of!(UserState, 2) == 24);
    assert!(size_of::<(u64, Untriggered)>() == 224);
    assert!(size_of::<(User, UserState)>() == 112);
    assert!(size_of::<UserCloidTracker>() == 128);
};
