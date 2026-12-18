//! FeeRateMapSerde conversion at #115 0x36a5440. The four lanes retain
//! wire order. No rate validation or floating-point operations occur here.

#[derive(Clone, Copy, Debug)]
pub struct FeeRateMap {
    first: f64,
    second: f64,
    third: f64,
    fourth: f64,
}

impl From<[f64; 4]> for FeeRateMap {
    fn from([first, second, third, fourth]: [f64; 4]) -> Self {
        Self {
            first,
            second,
            third,
            fourth,
        }
    }
}

impl FeeRateMap {
    /// Keep the reader's error intact and unpack only its successful result.
    #[inline]
    pub fn from_wire<E>(result: Result<[f64; 4], E>) -> Result<Self, E> {
        result.map(Self::from)
    }

    pub fn lanes(self) -> [f64; 4] {
        [self.first, self.second, self.third, self.fourth]
    }
}
