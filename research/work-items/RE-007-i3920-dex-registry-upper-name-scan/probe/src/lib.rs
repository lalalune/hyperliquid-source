#[repr(C)]
pub struct Row { pub prefix: [u64; 7], pub name: &'static [u8], pub suffix: [u64; 34] }
#[no_mangle]
pub fn registry_name_any(iter: &mut core::slice::Iter<'_, Row>, name: &[u8]) -> bool {
    iter.any(|row| row.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(name: &'static [u8]) -> Row { Row {prefix: [0; 7], name, suffix: [0; 34]} }
    #[test]
    fn layout() {
        assert_eq!(core::mem::size_of::<Row>(), 0x158);
        assert_eq!(core::mem::offset_of!(Row, name), 0x38);
    }
    #[test]
    fn empty_and_exhausted() {
        let rows = [];
        let mut i = rows.iter();
        assert!(!registry_name_any(&mut i, b""));
        let rows = [row(b"x"), row(b"ab")];
        let mut i = rows.iter();
        assert!(!registry_name_any(&mut i, b"ac"));
        assert_eq!(i.len(), 0);
        assert!(!registry_name_any(&mut i, b"ab"));
    }
    #[test]
    fn consumes_match_and_retains_suffix() {
        let rows = [row(b"a"), row(b"ab"), row(b"ac"), row(b"ab")];
        let mut i = rows.iter();
        assert!(registry_name_any(&mut i, b"ab"));
        assert_eq!(i.as_slice().as_ptr(), rows[2..].as_ptr());
        assert!(registry_name_any(&mut i, b"ab"));
        assert_eq!(i.len(), 0);
    }
    #[test]
    fn empty_name_and_binary_comparison() {
        let rows = [row(b""), row(b"a\0b"), row(b"a\0c")];
        let mut i = rows.iter();
        assert!(registry_name_any(&mut i, b""));
        assert_eq!(i.len(), 2);
        assert!(registry_name_any(&mut i, b"a\0c"));
        assert_eq!(i.len(), 0);
    }
}
