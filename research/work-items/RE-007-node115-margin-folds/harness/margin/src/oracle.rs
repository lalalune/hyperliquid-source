#[repr(C)]
pub struct Row {
    pub prefix: [u64; 4],
    pub mark: u64,
    pub suffix: [u64; 7],
}

pub struct Oracle {
    pub rows: Vec<Row>,
}

impl Oracle {
    #[inline(always)]
    pub fn mark(&self, asset: u64) -> u64 {
        self.rows[(asset % 10_000) as usize].mark
    }
}
