use crate::{DurationEntries, PriceErrorDuration, PriceKey};

impl<'a> DurationEntries<'a> {
    /// Resolve the duration entry before the caller writes timestamps.
    /// Valid flat storage has unique keys in ascending logical order.
    pub fn get_or_insert_duration(&mut self, key: PriceKey) -> &mut PriceErrorDuration<'a> {
        let initial = PriceErrorDuration {
            err_duration: 10.0,
            first_err_time: None,
            last_err_time: None,
        };
        if let Self::Tree(tree) = self {
            if tree.len() < 32 {
                *self = Self::Flat(core::mem::take(tree).into_iter().collect());
            }
        }
        let mut flat_index = None;
        if let Self::Flat(rows) = self {
            match rows.binary_search_by_key(&key, |row| row.0) {
                Ok(index) => flat_index = Some(index),
                Err(index) if rows.len() < 64 => {
                    rows.insert(index, (key, initial));
                    flat_index = Some(index);
                }
                Err(_) => *self = Self::Tree(core::mem::take(rows).into_iter().collect()),
            }
        }
        match self {
            Self::Tree(tree) => tree.entry(key).or_insert(initial),
            Self::Flat(rows) => &mut rows[flat_index.expect("resolved flat entry")].1,
        }
    }
}
