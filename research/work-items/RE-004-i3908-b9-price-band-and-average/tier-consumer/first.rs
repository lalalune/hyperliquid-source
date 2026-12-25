impl Table {
    pub(crate) fn first(&self) -> Option<&Row> {
        match self {
            Self::Small(rows) => rows.front().map(|(_, value)| value),
            Self::Large(rows) => rows.first_key_value().map(|(_, value)| value),
        }
    }
}
