// Keep the two occupied-entry operations visible as separate call targets.
#[inline(never)]
fn entry_ref<'a>(
    accounts: &'a mut Accounts<Trigger>,
    user: &Address,
) -> Entry<'a, Address, L1Map<u64, Trigger>> {
    accounts.entry_ref(user)
}

#[inline(never)]
fn remove_entry(
    entry: l1_map::OccupiedEntry<'_, Address, L1Map<u64, Trigger>>,
) -> (Address, L1Map<u64, Trigger>) {
    entry.remove_entry()
}

// Retain the generic reserve path across element sizes and alignments.
#[repr(align(64))]
struct Aligned([u8; 64]);

fn reserve_layouts() {
    black_box(Vec::<Address>::reserve as *const ());
    black_box(Vec::<u16>::reserve as *const ());
    black_box(Vec::<()>::reserve as *const ());
    black_box(Vec::<u8>::reserve as *const ());
    black_box(Vec::<[u8; 2048]>::reserve as *const ());
    black_box(Vec::<Aligned>::reserve as *const ());
}
