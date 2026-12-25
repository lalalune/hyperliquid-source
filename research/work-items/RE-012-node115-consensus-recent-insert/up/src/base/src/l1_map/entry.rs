// Node #115 Location constraint: the shared bounds check of OccupiedEntry::into_mut is
// reported at base/src/l1_map/entry.rs line 64 column 17 (0x642faf0). Only that coordinate
// is known; the original file contents are not.



























































&mut map.get_mut(idx)
               .expect("Out of bounds access")
    .1
