//! The buffer sort of icu_normalizer 1.5.0 (src/lib.rs, CharacterAndClass and sort_slice_by_ccc), reduced to the
//! types the sort touches: a character in the low 24 bits and its canonical combining class in the top byte.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CanonicalCombiningClass(pub u8);
pub struct CharacterAndClass(pub u32);
impl CharacterAndClass {
    pub fn ccc(&self) -> CanonicalCombiningClass {
        CanonicalCombiningClass((self.0 >> 24) as u8)
    }
}
#[inline(never)]
pub fn sort_slice_by_ccc(slice: &mut [CharacterAndClass]) {
    if slice.len() < 2 {
        return;
    }
    slice.sort_by_key(|cc| cc.ccc());
}
