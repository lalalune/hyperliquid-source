//! Opaque model of the base observer (constructor 0x1548bb0, 0x260 bytes).

pub struct Observer {
    /// +0x0 / +0x8: set by callers after construction.
    pub sample: Option<f64>,
    rest: [u64; 74],
}

impl Observer {
    #[inline(never)]
    pub fn new(scaled: bool, name: &str, a: f64) -> Self {
        let mut rest = [0u64; 74];
        rest[0] = name.len() as u64;
        rest[1] = a.to_bits();
        rest[2] = scaled as u64;
        Observer { sample: None, rest }
    }

    pub fn rest(&self) -> u64 {
        self.rest.iter().sum()
    }
}
