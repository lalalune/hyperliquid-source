/^    #\[inline(always)\]$/d
/^        self.insert_entry(value).into_mut()$/c\
        let inserted = match self {\
            Self::Small { map, idx, key } => {\
                map.insert(idx, (key, value));\
                Some(OccupiedEntry::Small { map, idx })\
            }\
            Self::Large(entry) => Some(OccupiedEntry::Large(entry.insert_entry(value))),\
        };\
        inserted.unwrap().into_mut()
