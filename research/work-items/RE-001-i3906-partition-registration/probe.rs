use std::collections::VecDeque;

type Row = (u64, [u64; 2]);

#[no_mangle]
pub fn first(q: &VecDeque<Row>, limit: &u64) -> usize {
    q.partition_point(|r| r.0 <= *limit)
}
