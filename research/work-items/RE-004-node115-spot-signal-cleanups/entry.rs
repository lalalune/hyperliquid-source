// Keep the two occupied-entry operations visible as separate call targets.
use l1_map::entry_ref;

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
    black_box(Vec::<()>::reserve as *const ());
    black_box(Vec::<u8>::reserve as *const ());
    black_box(Vec::<[u8; 2048]>::reserve as *const ());
    black_box(Vec::<Aligned>::reserve as *const ());
}
