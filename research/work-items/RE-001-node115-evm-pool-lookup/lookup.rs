// Compile-only layout witness for the pool at node #115 0x4210e00.
type Address = [u8; 20];

#[repr(C)]
pub struct Item([u64; 2], State);

pub type Map = l1_map::L1Map<Address, Vec<Item>>;

#[cfg_attr(not(inline_search), inline(never))]
fn position(
    rows: &std::collections::VecDeque<(Address, Vec<Item>)>,
    key: &Address,
) -> Result<usize, usize> {
    rows.binary_search_by(|(k, _)| k.cmp(key))
}

#[unsafe(no_mangle)]
pub fn contains(map: &Map, owner: &Address, hash: &[u8; 32]) -> bool {
    let batch = match map {
        l1_map::L1Map::Small(rows) => position(rows, owner)
            .ok()
            .and_then(|i| rows.get(i))
            .map(|row| &row.1),
        l1_map::L1Map::Large(tree) => tree.get(owner),
    };
    batch.is_some_and(|txs| txs.iter().any(|tx| resolve(&tx.1) == hash))
}

const _: () = {
    assert!(size_of::<Item>() == 352);
    assert!(std::mem::offset_of!(Item, 1) == 16);
    assert!(size_of::<Map>() == 32);
    assert!(size_of::<(Address, Vec<Item>)>() == 48);
};
