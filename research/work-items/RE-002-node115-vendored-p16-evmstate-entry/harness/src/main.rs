#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    p16_hb::anchor();
    wcb::anchor();
    std::hint::black_box(resvb::tr as fn(&mut alloy_primitives::map::AddressMap<alloy_primitives::map::HashSet<alloy_primitives::U256>>, usize) -> bool);
    std::hint::black_box(m_la::la as fn(&[(alloy_primitives::Address, Vec<alloy_primitives::B256>)]) -> alloy_primitives::map::AddressMap<alloy_primitives::map::HashSet<alloy_primitives::U256>>);
}

pub mod m_la {
    use alloy_primitives::{Address, B256, U256};
    use alloy_primitives::map::{AddressMap, HashSet};
    #[inline(never)]
    pub fn la(items: &[(Address, Vec<B256>)]) -> AddressMap<HashSet<U256>> {
        let mut map: AddressMap<HashSet<U256>> = AddressMap::default();
        for (a, slots) in items {
            map.entry(*a).or_default().extend(slots.iter().map(|k| U256::from_be_bytes(k.0)));
        }
        map
    }
}

pub mod wcb {
    #[inline(never)] pub fn w1(n: usize) -> revm_state::EvmState { revm_state::EvmState::with_capacity_and_hasher(n, Default::default()) }
    #[inline(never)] pub fn w2(n: usize) -> revm_state::EvmStorage { revm_state::EvmStorage::with_capacity_and_hasher(n, Default::default()) }
    pub fn anchor() { std::hint::black_box(w1 as fn(usize) -> revm_state::EvmState); std::hint::black_box(w2 as fn(usize) -> revm_state::EvmStorage); }
}

pub mod resvb {
    #[inline(never)]
    pub fn tr(m: &mut alloy_primitives::map::AddressMap<alloy_primitives::map::HashSet<alloy_primitives::U256>>, n: usize) -> bool { m.try_reserve(n).is_ok() }
}
