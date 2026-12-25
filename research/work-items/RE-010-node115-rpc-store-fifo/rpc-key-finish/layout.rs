#[repr(align(32))]
pub struct Wide(pub [u8; 32]);

pub fn wide(rows: &mut std::collections::VecDeque<Wide>, item: Wide, rank: usize) {
    rows.insert(rank, item);
}

pub fn byte(rows: &mut std::collections::VecDeque<[u8; 3]>, item: [u8; 3], rank: usize) {
    rows.insert(rank, item);
}
