//! #115 0x5be0cb0. Slot and address rows are supplied in bucket index
//! order (opposite to increasing memory addresses), including unused space.
use super::{Guard, Table, release::SizedRelease};

const GROUP: usize = 16;
const EMPTY: u8 = 255;
const PENDING: u8 = 128;

pub(super) fn write_tag(ctrl: &mut [u8], mask: usize, index: usize, tag: u8) {
    ctrl[index] = tag;
    ctrl[(index.wrapping_sub(GROUP) & mask) + GROUP] = tag;
}

pub(super) fn available(ctrl: &[u8], mask: usize, home: usize) -> usize {
    let mut start = home;
    let mut stride = 0;
    loop {
        if let Some(lane) = ctrl[start..start + GROUP]
            .iter()
            .position(|&b| b >= PENDING)
        {
            let index = (start + lane) & mask;
            if ctrl[index] >= PENDING {
                return index;
            }
            // A gap before the mirror on a sub-group table can alias a full row.
            return ctrl[..GROUP].iter().position(|&b| b >= PENDING).unwrap();
        }
        stride += GROUP;
        start = (start + stride) & mask;
    }
}

impl Guard<'_> {
    /// Model a hash unwind by returning Err from hash. An address table
    /// supplies a release sink, a slot table passes None. The hash callback
    /// sees the current row after any chain of swaps. Only occupied rows
    /// are meaningful on return. Requires a valid allocated table image.
    pub fn compact<E>(
        &mut self,
        rows: &mut [[u8; 64]],
        mut hash: impl FnMut(&[u8; 64]) -> Result<u64, E>,
        mut release: Option<&mut dyn FnMut(SizedRelease)>,
    ) -> Result<(), E> {
        let n = rows.len();
        assert!(n.is_power_of_two() && n >= 4);
        assert_eq!(self.controls.len(), n + GROUP);
        let mask = n - 1;
        for tag in &mut self.controls[..n.max(GROUP)] {
            *tag = if *tag < PENDING { PENDING } else { EMPTY };
        }
        self.controls.copy_within(..n.min(GROUP), n.max(GROUP));

        for current in 0..n {
            while self.controls[current] == PENDING {
                let h = match hash(&rows[current]) {
                    Ok(h) => h,
                    Err(err) => {
                        if let Some(sink) = release.take() {
                            self.unwind_addresses(
                                |distance| {
                                    let row = &rows[distance / 64 - 1];
                                    let word =
                                        |i| usize::from_le_bytes(row[i..i + 8].try_into().unwrap());
                                    (word(24), word(32))
                                },
                                sink,
                            );
                        } else {
                            self.unwind(Table::Slots);
                        }
                        return Err(err);
                    }
                };
                let home = h as usize & mask;
                let tag = (h >> 57) as u8;
                let dst = available(self.controls, mask, home);
                let group = |i: usize| (i.wrapping_sub(home) & mask) / GROUP;
                if group(current) == group(dst) {
                    write_tag(self.controls, mask, current, tag);
                    break;
                }
                let vacant = self.controls[dst] == EMPTY;
                write_tag(self.controls, mask, dst, tag);
                if vacant {
                    write_tag(self.controls, mask, current, EMPTY);
                    rows[dst] = rows[current];
                    break;
                }
                rows.swap(dst, current);
            }
        }
        self.recount(mask);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_table_gap_alias_retries_from_zero() {
        let mut tags = [EMPTY; 24];
        tags[..8].fill(1);
        tags[2] = PENDING;
        tags.copy_within(..8, 16);
        assert_eq!(available(&tags, 7, 7), 2);
    }

    #[test]
    fn short_groups_skip_old_tombstones_and_keep_padding() {
        for n in [4, 8, 16] {
            let mut tags = [EMPTY; 32];
            let mut rows = [[0; 64]; 16];
            tags[0] = PENDING;
            tags[n - 1] = 1;
            rows[n - 1][0] = 42;
            let mut guard = Guard {
                controls: &mut tags[..n + 16],
                items: 1,
                growth_left: 0,
            };
            guard
                .compact(
                    &mut rows[..n],
                    |r| {
                        assert_eq!(r[0], 42);
                        Ok::<_, ()>(u64::MAX)
                    },
                    None,
                )
                .unwrap();
            assert_eq!(guard.controls[n - 1], 127);
            assert_eq!(guard.controls[n + 15], 127);
            assert!(
                guard
                    .controls
                    .iter()
                    .enumerate()
                    .all(|(i, &x)| i == n - 1 || i == n + 15 || x == EMPTY)
            );
            assert_eq!(guard.growth_left, if n < 16 { n - 2 } else { 13 });
        }
    }

    #[test]
    fn failed_slot_hash_preserves_unprocessed_tags() {
        let mut tags = [EMPTY; 48];
        tags[..3].copy_from_slice(&[0, 128, 127]);
        let mut rows = [[0; 64]; 32];
        rows[2][0] = 9;
        let mut guard = Guard {
            controls: &mut tags,
            items: 2,
            growth_left: 0,
        };
        assert_eq!(
            guard.compact(
                &mut rows,
                |r| if r[0] == 9 { Err(9) } else { Ok(6 << 57) },
                None
            ),
            Err(9)
        );
        assert_eq!(&guard.controls[..3], &[6, 255, 128]);
        assert_eq!(&guard.controls[..16], &guard.controls[32..]);
        assert_eq!((guard.items, guard.growth_left), (2, 26));
    }
}
