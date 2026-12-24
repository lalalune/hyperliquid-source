    // MIT. Replace the original paired probe's insert contract.
    #[inline(never)]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        if let Self::Large(tree) = self {
            if tree.len() < 32 {
                *self = Self::Small(std::mem::take(tree).into_iter().collect());
            }
        }
        if let Self::Small(rows) = self {
            let slot = rows.binary_search_by(|row| row.0.cmp(&key));
            if slot.is_err() && rows.len() >= 64 {
                *self = Self::Large(std::mem::take(rows).into_iter().collect());
            } else if let Self::Small(rows) = self {
                return match slot {
                    Ok(i) => Some(std::mem::replace(&mut rows[i].1, value)),
                    Err(i) => {
                        rows.insert(i, (key, value));
                        let _ = &mut rows[i].1;
                        None
                    }
                };
            }
        }
        match self {
            Self::Large(tree) => match tree.entry(key) {
                std::collections::btree_map::Entry::Occupied(mut entry) => Some(entry.insert(value)),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(value);
                    None
                }
            },
            Self::Small(_) => unreachable!(),
        }
    }
