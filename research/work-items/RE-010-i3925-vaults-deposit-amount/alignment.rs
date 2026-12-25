#[inline(never)]
pub fn append_extra(q: &mut VecDeque<u32>, row: u32) {
    q.push_back(row);
}

#[repr(align(64))]
pub struct Wide([u8; 64]);
#[inline(never)]
pub fn append_wide(q: &mut VecDeque<Wide>, row: Wide) {
    q.push_back(row);
}
