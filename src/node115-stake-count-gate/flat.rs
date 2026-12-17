//! Node #115 flat key projection for both fields of the stake/count gate.
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
use node115_stake_count_gate::Key;
/// Borrowed flat variant of one source map at 0x28aa050. The row slice
/// spans capacity, including inactive slots (supply initialized padding).
/// The caller must select this variant before constructing the view.
#[derive(Clone, Copy)]
pub struct FlatRing<'a> {
    pub rows: &'a [[u8; 96]],
    pub head: usize,
    pub len: usize,
}

impl<'a> FlatRing<'a> {
    /// Project keys in collector order. Empty descriptors ignore head.
    /// A nonempty head may include one extra lap, as in the native
    /// conditional subtraction. Reject ranges requiring further wrapping.
    pub fn keys(self) -> Option<impl Iterator<Item = Key> + 'a> {
        let capacity = self.rows.len();
        if self.len > capacity {
            return None;
        }
        let start = if self.len == 0 {
            0
        } else if self.head >= capacity {
            self.head - capacity
        } else {
            self.head
        };
        if self.len != 0 && start >= capacity {
            return None;
        }
        let (prefix, suffix) = self.rows.split_at(start);
        Some(
            suffix
                .iter()
                .chain(prefix)
                .take(self.len)
                .map(|row| row[..20].try_into().unwrap()),
        )
    }
}
