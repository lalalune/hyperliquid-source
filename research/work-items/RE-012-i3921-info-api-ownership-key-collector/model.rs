// Independently authored, MIT. Layout is the observed #115 borrowed iterator.
use std::collections::BTreeSet;
type Key = [u8; 20];
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Borrowed { pub words: [usize; 9] }
unsafe extern "C" { fn tree_next(state: *mut Borrowed) -> *const Key; }
impl Iterator for Borrowed {
    type Item = Key;
    fn next(&mut self) -> Option<Key> {
        let p = if self.words[0] == 2 {
            if self.words[1] == self.words[2] {
                self.words.swap(1, 3);
                self.words.swap(2, 4);
            }
            if self.words[1] == self.words[2] { return None; }
            let p = self.words[1] as *const Key;
            self.words[1] += 20;
            p
        } else { unsafe { tree_next(self) } };
        if p.is_null() { None } else { Some(unsafe { p.read_unaligned() }) }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = if self.words[0] == 2 {
            (self.words[2] - self.words[1]) / 20 + (self.words[4] - self.words[3]) / 20
        } else { self.words[8] };
        (n, Some(n))
    }
}
/// Requires valid borrowed ranges or a valid target tree iterator and writable out.
/// tree_next remains a separately linked dependency. Never executes captured code.
#[unsafe(no_mangle)]
pub unsafe fn collect_keys(out: *mut BTreeSet<Key>, input: *const Borrowed) {
    let copy = unsafe { input.read() };
    unsafe { out.write(copy.collect()); }
}
#[cfg(test)]
mod tests {
    use super::*;
    // Controlled stand-in for the external traversal: words 2/3 are a slice cursor.
    // This checks collector ownership, NOT native tree traversal equivalence.
    #[unsafe(no_mangle)]
    unsafe extern "C" fn tree_next(s: *mut Borrowed) -> *const Key {
        let s = unsafe { &mut *s };
        if s.words[8] == 0 { return std::ptr::null(); }
        let p = s.words[2] as *const Key;
        s.words[2] += 20; s.words[8] -= 1; p
    }
    fn collect(b: &Borrowed) -> BTreeSet<Key> {
        let mut o = std::mem::MaybeUninit::uninit();
        unsafe { collect_keys(o.as_mut_ptr(), b); o.assume_init() }
    }
    fn ring(a: &[Key], b: &[Key]) -> Borrowed {
        Borrowed { words: [2, a.as_ptr() as usize, a.as_ptr() as usize + a.len()*20,
            b.as_ptr() as usize, b.as_ptr() as usize + b.len()*20, 0, 0, 0, b.len()] }
    }
    fn oracle(xs: &[Key]) -> Vec<Key> {
        // Insertion into a sorted unique vector, independent of BTreeSet collect.
        let mut out = Vec::new();
        for x in xs { if let Err(i) = out.binary_search(x) { out.insert(i, *x); } }
        out
    }
    #[test]
    fn split_boundaries_and_ownership() {
        for n in [0,1,2,10,11,12,20,21,22,64,65,204,205,257] {
            let mut rows: Vec<Key> = (0..n).map(|i| {
                let mut x = [0u8;20]; x[0] = ((i*17)%31) as u8;
                x[19] = (i%7) as u8; x
            }).collect();
            let snapshot = rows.clone(); let expected = oracle(&rows);
            for split in 0..=n {
                let b = ring(&rows[..split], &rows[split..]); let before = b;
                assert_eq!(b.size_hint(), (n, Some(n)));
                let out = collect(&b);
                assert_eq!(out.into_iter().collect::<Vec<_>>(), expected);
                assert_eq!(b,before); assert_eq!(rows,snapshot);
            }
            let b = ring(&rows, &[]); let owned = collect(&b);
            rows.fill([255;20]); drop(rows);
            assert_eq!(owned.into_iter().collect::<Vec<_>>(), expected);
        }
    }
    #[test]
    fn all_twenty_bytes_and_duplicates() {
        for lane in 0..20 {
            for value in [1,127,128,255] {
                let zero = [0;20]; let mut other = zero; other[lane] = value;
                let rows = [other,zero,other,zero,other];
                let out = collect(&ring(&rows[..2], &rows[2..]));
                assert_eq!(out.into_iter().collect::<Vec<_>>(), vec![zero,other]);
            }
        }
        let mut a=[0;20]; a[0]=1; let mut b=[0;20]; b[19]=255;
        assert_eq!(collect(&ring(&[a,b],&[])).into_iter().collect::<Vec<_>>(),vec![b,a]);
    }
    #[test]
    fn tree_dependency_handoff_and_copy() {
        for n in 0..=65 {
            let rows: Vec<Key> = (0..n).map(|i| [((n-i)%13) as u8;20]).collect();
            let state = Borrowed { words: [1,0,rows.as_ptr() as usize,0,1,0,0,0,n] };
            let before = state;
            assert_eq!(collect(&state).into_iter().collect::<Vec<_>>(), oracle(&rows));
            assert_eq!(state,before);
        }
    }
}
