// MIT. Name and panic coordinates from the #115 Location at 0x648b990.
use super::{Dex, RowError, State};

impl State {
    #[inline(always)]
    pub fn row(&self, index: usize) -> &Dex {
        // The eager error is dropped on success too.
        let item = self.rows.get(index);
        use RowError::Unknown;
        // Keep the observed unwrap at line 11, column 29.
        item.ok_or(Unknown).unwrap()
    }
}
