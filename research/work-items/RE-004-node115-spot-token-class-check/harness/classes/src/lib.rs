//! Token classes: 0 for an ordinary token.
pub struct Classes { rows: Vec<(u64, u8)> }
impl Classes {
    #[inline(never)]
    pub fn class_of(&self, token: usize) -> bool {
        match self.rows.get(token) { Some(row) => row.1 != 0 && row.0 != token as u64, None => false }
    }
}
