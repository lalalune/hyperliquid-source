// Row-level destruction is the comparison boundary. No release body is linked.
#[repr(C)]
pub struct Row(u64, Option<u64>, [u64; 7]);

const _: () = assert!(size_of::<Row>() == 80);

impl Drop for Row {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_row(self) }
    }
}
unsafe extern "Rust" {
    fn release_row(value: *mut Row);
}

#[inline(never)]
pub fn drain(rows: VecDeque<Row>) -> Vec<Row> {
    rows.into_iter().collect()
}

#[inline(never)]
pub fn extra(rows: VecDeque<Row>) -> Vec<Row> {
    let mut v: Vec<Row> = rows.into_iter().collect();
    v.reverse();
    v
}
