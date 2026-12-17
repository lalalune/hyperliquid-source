#[derive(Clone, Copy)]
pub enum Leverage {
    Cross(u32),
    Isolated(u32, i64),
}

#[repr(C)]
pub struct OracleRow {
    pub prefix: [u64; 4],
    pub mark: u64,
    pub suffix: [u64; 7],
}

#[repr(C)]
pub struct Oracle {
    pub rows: Vec<OracleRow>,
}

#[repr(C)]
pub struct Meta {
    pub words: [u64; 4],
}
