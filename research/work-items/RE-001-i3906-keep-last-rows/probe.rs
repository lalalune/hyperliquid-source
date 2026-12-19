#[repr(C)]
pub struct Row {
    key: [u8; 20],
    words: [u64; 7],
}
#[no_mangle]
pub fn compact(rows: &mut Vec<Row>) {
    rows.dedup_by(|a, b| {
        if a.key == b.key {
            std::mem::swap(a, b);
            true
        } else {
            false
        }
    });
}
fn main() {
    compact(&mut std::hint::black_box(Vec::new()));
}
