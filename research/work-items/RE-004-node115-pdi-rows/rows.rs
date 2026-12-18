include!("allocator.rs");
#[repr(C)]
#[derive(Debug, PartialEq)]
pub struct Row {
    pub name: String,
    pub word: u32,
    pub flag: u8,
    pub decimals: u8,
}
impl Clone for Row {
    fn clone(&self) -> Self {
        Self {
            decimals: self.decimals,
            name: self.name.clone(),
            word: self.word,
            flag: self.flag,
        }
    }
}
const _: () = {
    assert!(std::mem::size_of::<Row>() == 32);
    assert!(std::mem::offset_of!(Row, word) == 24);
    assert!(std::mem::offset_of!(Row, flag) == 28);
    assert!(std::mem::offset_of!(Row, decimals) == 29);
};
// The input is a vector header. A slice argument has a different ABI.
#[inline(never)]
fn clone_rows(rows: &Vec<Row>) -> Vec<Row> {
    rows.as_slice().to_vec()
}
fn main() {
    std::hint::black_box(clone_rows as *const ());
}
#[test]
fn empty() {
    let r = Vec::with_capacity(8);
    let s = clone_rows(&r);
    assert_eq!((s.len(), s.capacity()), (0, 0));
}
#[test]
fn exact_capacity_and_owned_strings() {
    let mut rows = Vec::with_capacity(8);
    for (name, word, flag, decimals) in [("", 0, 0, 0), ("x", u32::MAX, 1, 255), ("β\0", 123, 0, 7)]
    {
        let mut text = String::with_capacity(64);
        text.push_str(name);
        rows.push(Row {
            name: text,
            word,
            flag,
            decimals,
        });
    }
    let mut copy = clone_rows(&rows);
    assert_eq!(copy, rows);
    assert_eq!(copy.capacity(), 3);
    for (src, dst) in rows.iter().zip(&copy) {
        assert_eq!(dst.name.len(), dst.name.capacity());
        if !src.name.is_empty() {
            assert_ne!(src.name.as_ptr(), dst.name.as_ptr());
        }
    }
    copy[1].name.push('y');
    assert_eq!(&rows[1].name, "x");
}
