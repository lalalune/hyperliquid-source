//! Layout stand-in: only the size (0x260) and the report slot at +0x10 matter to the wrapper.
//! The real observer is node 0x1547530 (RE-015-node115-base-latency-observer-record), reached through the GOT.
#[repr(C)]
pub struct Histogram {
    pub head: Option<usize>,
    /// Set by observe when it writes a report: (next sampling stride, samples in the period).
    pub last: Option<(usize, usize)>,
    pub rest: [usize; 71],
}

impl Histogram {
    pub fn new() -> Self {
        Histogram { head: None, last: None, rest: [0; 71] }
    }

    #[inline(never)]
    pub fn observe(&mut self, value: f64, count: usize) {
        self.rest[count % 71] = value as usize;
        if value > 3.0 {
            self.last = Some((count, value as usize));
        }
    }
}
