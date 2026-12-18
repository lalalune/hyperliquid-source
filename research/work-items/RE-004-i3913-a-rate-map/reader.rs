impl From<FeeRateMapSerde> for FeeRateMap {
    fn from(wire: FeeRateMapSerde) -> Self {
        Self::from(wire.0)
    }
}
