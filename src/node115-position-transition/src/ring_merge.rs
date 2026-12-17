use crate::{book::merge_occupied, merge::Saturation, ring::PositionRing};

impl PositionRing {
    /// First pass of 0x4205f50 for sorted, unique ring inputs. Leaves the
    /// source ready for residual iteration. Only destination count changes.
    pub fn merge_shared(
        &mut self,
        source: &mut Self,
        active: &mut u64,
        mut report: impl FnMut(u64, Saturation),
    ) {
        for entry in self.snapshot().visits() {
            let other = source.remove(entry.key);
            let row = self
                .occupied(entry.key)
                .expect("snapshot key remains occupied");
            if let Some(next) =
                merge_occupied(row, other.as_ref(), *active, |e| report(entry.key, e))
            {
                *active = next;
            }
        }
    }
}
