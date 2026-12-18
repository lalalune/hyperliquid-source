impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    pub fn insert(self, value: V) -> &'a mut V {
        match self.insert_entry(value) {
            OccupiedEntry::Small { map, idx } => OccupiedEntry::row_mut(map, idx),
            OccupiedEntry::Large(e) => e.into_mut(),
        }
    }

    #[inline(always)]
    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                OccupiedEntry::Small { map, idx }
            }
            Self::Large(entry) => {
                (OccupiedEntry::Large as fn(_) -> _)(entry.insert_entry(value))
            }
        }
    }
}
