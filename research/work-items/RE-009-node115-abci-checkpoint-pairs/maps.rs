// Sequence of borrowed (key, value) tuples in insertion order.
// The index map supplies both the lookup index and the 64/48-byte buckets.
use fu::{FpDecimal, L1Map};
use indexmap::IndexMap;
use params::BackstopLiquidatorTokenParams;

// A named key also changes the forced-bytes path. The tuple checks
// the newtype before running the address encoder or the unsigned writer.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct User(pub Address);
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoleToken(pub usize);

pub struct SeqMap<K, V>(pub IndexMap<K, V>);
impl<K: Serialize, V: Serialize> Serialize for SeqMap<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        indexmap::map::serde_seq::serialize(&self.0, s)
    }
}
impl<K, V> SeqMap<K, V> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
type Paid = SeqMap<User, PriorityGasPaid>;
// The two earlier context writers still share the user-key specialization.
type Extra0 = SeqMap<User, u64>;
type Extra1 = SeqMap<User, i64>;

#[derive(Serialize)]
pub struct BackstopLiquidator {
    #[serde(skip_serializing_if = "Option::is_none")]
    e: Option<Duration>,
    #[serde(skip_serializing_if = "SeqMap::is_empty")]
    er: SeqMap<BoleToken, BackstopLiquidatorTokenParams>,
}

#[derive(Serialize)]
pub struct Reserves {
    #[serde(skip_serializing_if = "zero")]
    u: bool,
    p: FpDecimal,
    t: L1Map<BoleToken, Reserve>,
}

#[derive(Serialize, Default, PartialEq)]
#[serde(transparent)]
pub struct UserCounter(BucketCounter);

#[derive(Serialize)]
pub struct BoleUserState {
    #[serde(skip_serializing_if = "zero")]
    o: UserCounter,
    t: L1Map<BoleToken, LegMap<UserTokenLegState>>,
}

// Shared unknown-length map context for the serializer, outside the record.
#[derive(Serialize)]
struct ExtraFlatten {
    count: u64,
    #[serde(flatten)]
    with: BucketGuard,
}
#[inline(never)]
fn save_flat(g: &ExtraFlatten, p: &str) -> anyhow::Result<()> {
    fu::write_value(g, p)
}
