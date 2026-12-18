// MIT. Layout witness for the constructor boundary, not a clock or reporting implementation.
#[repr(C)]
pub struct Observer {
    pub fine: Option<f64>,
    cached: [u64; 3],
    pub name: String,
    samples: std::collections::VecDeque<f64>,
    pending: Vec<f64>,
    state: [u64; 52],
    pub factor: f64,
    times: [u32; 15],
    pub scaled: bool,
    pub mode: u8,
}
impl Observer {
    #[inline(never)]
    pub fn new(mode: u8, name: &str, factor: f64) -> Self {
        Self {
            fine: None,
            cached: [0; 3],
            name: name.to_owned(),
            samples: Default::default(),
            pending: Vec::new(),
            state: [0; 52],
            factor,
            times: [0; 15],
            scaled: false,
            mode,
        }
    }
}
