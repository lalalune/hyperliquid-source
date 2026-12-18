// Independently authored, MIT. #115 ELF VAs 0x6144fd0 and 0x6145230.
// Native C++ string/exception ABI is intentionally not represented.
pub trait Comparator {
    fn separator(&self, key: &mut Vec<u8>, limit: &[u8]);
    fn successor(&self, key: &mut Vec<u8>);
    fn compare(&self, left: &[u8], right: &[u8]) -> i32;
}
#[derive(Debug, PartialEq, Eq)]
pub struct ShortInternalKey;
const TRAILER: [u8; 8] = [0x16, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];

#[inline(never)]
pub fn internal_separator(c: &dyn Comparator, key: &mut Vec<u8>, limit: &[u8]) -> Result<bool, ShortInternalKey> {
    let n = key.len().checked_sub(8).ok_or(ShortInternalKey)?;
    let m = limit.len().checked_sub(8).ok_or(ShortInternalKey)?;
    let original = &key[..n];
    let mut proposed = original.to_vec();
    c.separator(&mut proposed, &limit[..m]);
    if proposed.len() <= n && c.compare(original, &proposed) < 0 {
        proposed.extend_from_slice(&TRAILER);
        *key = proposed;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[inline(never)]
pub fn internal_successor(c: &dyn Comparator, key: &mut Vec<u8>) -> Result<bool, ShortInternalKey> {
    let n = key.len().checked_sub(8).ok_or(ShortInternalKey)?;
    let original = &key[..n];
    let mut proposed = original.to_vec();
    c.successor(&mut proposed);
    if proposed.len() <= n && c.compare(original, &proposed) < 0 {
        proposed.extend_from_slice(&TRAILER);
        *key = proposed;
        Ok(true)
    } else {
        Ok(false)
    }
}
