// The row write behind 0x5828a30: the generic body of 0x57c49f0 and 0x57c5120 (RE-009-i3910-storage-dec24-row-writes),
// here for a block value.
impl<K: Part + Ord, L: Part + Ord, V: serde::Serialize + Clone> Tracked<K, L, V> {
    #[inline]
    pub fn put<'a>(&mut self, all: impl IntoIterator<Item = (K, L, &'a V)>) where V: 'a {
        let _start = Instant::now();
        let mut batch = WriteBatch::default();
        for (k, at, value) in all {
            let state = self.cache.track(&self.table, k);
            #[cfg(not(neg_vec))]
            let rows: Vec<(L, &V)> = std::iter::once((at, value)).collect();
            #[cfg(neg_vec)]
            let rows = vec![(at, value)];
            let last = match state.as_deref() {
                Some(Rows::Span { last, .. }) => Some(*last),
                _ => None,
            };
            let (Some(&(first, _)), Some(&(end, _))) = (rows.first(), rows.last()) else { return };
            if last.is_some_and(|x| first < x) {
                continue;
            }
            let mut added = 0u64;
            for (l, value) in rows {
                let key = self.table.row_key(k, l);
                let new = last.is_none_or(|x| l > x);
                if let Log::On(log) = &mut self.log {
                    record(log, utc_now(), &Logged { key: k, at: l, value });
                }
                batch.put(key, self.table.mode.encode_or_empty(value));
                added += new as u64;
            }
            let tracking = self.table.mode.tracking();
            if let Some(s) = state {
                match s {
                    Rows::Empty => {
                        *s = match tracking {
                            Tracking::First => Rows::First(first),
                            Tracking::Rows => Rows::Span { first, last: end, rows: added },
                            Tracking::Nothing => return,
                        }
                    }
                    Rows::First(_) => {}
                    Rows::Span { rows, last, .. } => {
                        *last = end;
                        #[cfg(not(neg_saturating))]
                        {
                            let (sum, over) = rows.overflowing_add(added);
                            *rows = if over { rows.saturating_add(added) } else { sum };
                        }
                        #[cfg(neg_saturating)]
                        {
                            *rows = rows.saturating_add(added);
                        }
                    }
                }
            }
        }
        if let Err(e) = self.table.db.write(batch) {
            drop(e);
        }
    }
}
