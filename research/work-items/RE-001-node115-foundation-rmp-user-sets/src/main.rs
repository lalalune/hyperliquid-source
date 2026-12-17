use alt_state_decode::{L1Map, User};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn read<K: Ord + serde::de::DeserializeOwned, V: serde::de::DeserializeOwned>(bytes: &[u8]) {
    let _ = black_box(rmp_serde::from_slice::<L1Map<K, V>>(bytes));
}

fn main() {
    let b = black_box(&[][..]);
    type Users = std::collections::btree_set::IntoIter<User>;
    black_box(Users::next as *const ());
    black_box(Users::next_back as *const ());
    use alt_state_decode::{
        agents::MultiSigSigners, votes::OutcomeSubDeployerActionVariant, ValidatorState,
    };
    use std::collections::BTreeSet;
    read::<OutcomeSubDeployerActionVariant, BTreeSet<User>>(b);
    read::<row_reads::Hip3SubDeployerActionVariant, BTreeSet<User>>(b);
    read::<User, MultiSigSigners>(b);
    read::<User, ValidatorState>(b);
}
