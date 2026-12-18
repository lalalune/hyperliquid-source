pub type Diagnostic = ([u8; 32], u64);
pub fn append(v: &mut Vec<Diagnostic>, item: Diagnostic) {
    v.push(item);
}
