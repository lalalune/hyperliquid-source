// Extension to the MIT RE-010 stream action probe. Object-only.
impl Exchange {
    #[inline(never)]
    pub fn pending(&mut self, rows: Vec<Row>) -> Vec<Receipt> {
        rows.into_iter().map(|row| self.receipt(row)).collect()
    }
}
