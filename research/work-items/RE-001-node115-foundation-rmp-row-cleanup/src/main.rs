use alt_state_decode::{CValidator, CValidatorStakes, L1Map, Round, Stake};
use serde::de::{self, Deserialize, Deserializer, MapAccess, Visitor};
use std::hint::black_box;
use std::marker::PhantomData;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct Rows<K, V>(PhantomData<(K, V)>);

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Rows<K, V> {
    type Value = L1Map<K, V>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a map")
    }
    #[inline(never)]
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let limit = (1 << 20) / std::mem::size_of::<(K, V)>();
        let mut entries = Vec::with_capacity(map.size_hint().unwrap_or_default().min(limit));
        while let Some(entry) = map.next_entry()? {
            entries.push(entry);
        }
        L1Map::from_unique_rows(entries).ok_or_else(|| de::Error::custom("duplicate key"))
    }
}
type Reader<'a> = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'a, [u8]>>;
fn read<'a, K: Deserialize<'a> + Ord, V: Deserialize<'a>>(
    d: &mut Reader<'a>,
) -> Result<L1Map<K, V>, rmp_serde::decode::Error> {
    d.deserialize_any(Rows(PhantomData))
}

fn main() {
    fn retain<K, V>() {
        type Rows<K, V> = std::collections::btree_map::IntoIter<K, V>;
        black_box(Rows::<K, V>::next as *const ());
        black_box(Rows::<K, V>::next_back as *const ());
    }
    black_box(read::<Round, CValidatorStakes> as *const ());
    retain::<CValidator, Stake>();
    retain::<CValidator, ()>();
    black_box(std::ptr::drop_in_place::<CValidatorStakes> as unsafe fn(_));
    use alt_state_decode::{votes::OutcomeSubDeployerActionVariant, Proposal, User, UserUsd, Vote};
    use row_reads::{BridgeValidator, DeployerState, L1TxHash, OutcomeDeployer, Votes};
    black_box(read::<UserUsd, Votes> as *const ());
    black_box(read::<OutcomeDeployer, DeployerState> as *const ());
    black_box(read::<L1TxHash, Proposal> as *const ());
    black_box(std::ptr::drop_in_place::<Votes> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<DeployerState> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Proposal> as unsafe fn(_));
    retain::<User, Vote>();
    retain::<BridgeValidator, ()>();
    retain::<OutcomeSubDeployerActionVariant, std::collections::BTreeSet<User>>();
}
