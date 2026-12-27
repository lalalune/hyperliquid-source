#[repr(C)]
pub struct Row(pub u32, pub [u32; 67]);
pub struct Active<'a> {
    entries: std::iter::Enumerate<std::slice::Iter<'a, Row>>,
    live: usize,
}
impl<'a> Iterator for Active<'a> {
    type Item = (usize, &'a Row);
    fn next(&mut self) -> Option<Self::Item> {
        while let Some((i, v)) = self.entries.next() {
            if v.0 != 2 {
                self.live = self.live.saturating_sub(1);
                return Some((i, v));
            }
        }
        None
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.live, Some(self.live))
    }
}
#[unsafe(no_mangle)]
pub static POINTER: fn(Active<'static>) -> Vec<(usize, &'static Row)> = collect_active;
#[unsafe(no_mangle)]
pub fn collect_active(rows: Active<'_>) -> Vec<(usize, &Row)> {
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn indices(tags: &[u32], live: usize) -> Vec<usize> {
        let rows: Vec<_> = tags.iter().map(|tag| Row(*tag, [0; 67])).collect();
        let pairs = collect_active(Active {
            entries: rows.iter().enumerate(),
            live,
        });
        for &(i, row) in &pairs {
            assert!(std::ptr::eq(row, &rows[i]));
        }
        pairs.into_iter().map(|(i, _)| i).collect()
    }

    #[test]
    fn slot_offsets() {
        assert_eq!(size_of::<Row>(), 272);
        assert_eq!(size_of::<Active<'_>>(), 32);
        assert!(indices(&[], 0).is_empty());
        assert!(indices(&[2, 2], 0).is_empty());
        assert_eq!(indices(&[2, 0, 2, 1, 2], 2), [1, 3]);
        // An underestimate forces the growth path without changing the indices.
        assert_eq!(indices(&[0, 1, 2, 0, 1, 0, 1], 1), [0, 1, 3, 4, 5, 6]);
        assert_eq!(indices(&[u32::MAX, 3, 2], 5), [0, 1]);
    }
}
