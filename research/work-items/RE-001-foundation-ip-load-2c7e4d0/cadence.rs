impl Cadence {
    pub fn fresh() -> Cadence {
        Cadence {
            interval: 5.0,
            last: None,
        }
    }
}
