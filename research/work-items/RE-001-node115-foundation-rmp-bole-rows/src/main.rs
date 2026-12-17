use row_reads::BoleUserState;
use alt_state_decode::{L1Map, User};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn read<K: Ord + serde::de::DeserializeOwned, V: serde::de::DeserializeOwned>(bytes: &[u8]) {
    let _ = black_box(rmp_serde::from_slice::<L1Map<K, V>>(bytes));
}

fn main() {
    let b = black_box(&[][..]);
    use alt_state_decode::{exch::{BoleToken, LegMap, UserTokenLegState}};
    fn retain<K, V>() {
        type Rows<K, V> = std::collections::btree_map::IntoIter<K, V>;
        black_box(Rows::<K, V>::next as *const ());
        black_box(Rows::<K, V>::next_back as *const ());
    }
    read::<User, BoleUserState>(b);
    retain::<BoleToken, LegMap<UserTokenLegState>>();
}
