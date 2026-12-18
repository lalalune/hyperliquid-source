#[repr(C)]
#[derive(Clone)]
pub struct Digest {
    pub hash: [u8; 2048],
    pub count: u64,
    pub bytes: u64,
}
pub fn append(rows: &mut Vec<Digest>, row: Digest) {
    rows.push(row)
}
