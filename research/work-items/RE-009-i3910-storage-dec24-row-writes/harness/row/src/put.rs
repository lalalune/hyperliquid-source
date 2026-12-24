// The row write behind 0x57c49f0 and 0x57c5120: one generic body, instantiated per value type.
// `$encode` is the only difference between the two instances (see README, Limits).
macro_rules! row_write {
    ($name:ident, $encode:ident) => {
        impl<K: Part + Ord, L: Part + Ord, V: serde::Serialize + Clone> Tracked<K, L, V> {
            #[inline(always)]
            pub fn $name<'a>(&mut self, all: impl IntoIterator<Item = (K, L, &'a V)>) where V: 'a {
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
                    #[cfg(not(neg_continue))]
                    let (Some(&(first, _)), Some(&(end, _))) = (rows.first(), rows.last()) else { return };
                    #[cfg(neg_continue)]
                    let (Some(&(first, _)), Some(&(end, _))) = (rows.first(), rows.last()) else { continue };
                    if last.is_some_and(|x| first < x) {
                        continue;
                    }
                    let mut added = 0u64;
                    for (l, value) in rows {
                        let key = self.table.row_key(k, l);
                        let new = last.is_none_or(|x| l > x);
                        if let Log::On(log) = &mut self.log {
                            record(log, utc_now(), Logged { key: k, at: l, value });
                        }
                        batch.put(key, self.table.mode.$encode(value));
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
                                #[cfg(neg_plain_add)]
                                let max = |n: u64| n;
                                #[cfg(not(neg_plain_add))]
                                let max = |n: u64| n.max(0);
                                // `max(0)` does nothing to a u64; it only delays a fold (see README).
                                let (sum, over) = rows.overflowing_add(max(added));
                                *rows = if over { rows.saturating_add(max(added)) } else { sum };
                            }
                        }
                    }
                }
                if let Err(e) = self.table.db.write(batch) {
                    drop(e);
                }
            }
        }
    };
}
#[cfg(not(neg_swap_encode))]
row_write!(put, joined);
#[cfg(not(neg_swap_encode))]
row_write!(put_split, split);
#[cfg(neg_swap_encode)]
row_write!(put, split);
#[cfg(neg_swap_encode)]
row_write!(put_split, joined);
