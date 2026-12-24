//! Layout stand-in for the 608-byte observer built by 0x1548bb0. Only the
//! secondary threshold (+0x0) and the sampling byte (+0x25c) are modelled.
//! The constructor body is a placeholder; its parameter order is evidence.
#[repr(C)]
pub struct Observer {
    secondary: Option<f64>,
    body: [u64; 73],
    tail: [u8; 4],
    sampled: bool,
    pad: [u8; 3],
}

impl Observer {
    #[inline(never)]
    pub fn new(mode: bool, primary: f64, name: &str) -> Self {
        let mut body = [0; 73];
        body[0] = mode as u64;
        body[1] = name.len() as u64;
        body[2] = primary.to_bits();
        std::hint::black_box(&mut body);
        Self { secondary: None, body, tail: [0; 4], sampled: false, pad: [0; 3] }
    }

    #[inline]
    pub fn sampled(mut self, secondary: f64) -> Self {
        self.secondary = Some(secondary);
        self.sampled = true;
        self
    }
}
