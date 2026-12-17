#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;
use std::hint::black_box;

#[inline(never)]
pub fn use_dyn<'a>(a: &'a BTreeSet<String>) -> &'a dyn fmt::Debug {
    a
}

#[inline(never)]
pub fn use_entries_2(f: &mut fmt::Formatter<'_>, s: &BTreeSet<String>) -> fmt::Result {
    f.debug_set().entries(s.iter()).finish()
}

#[inline(never)]
pub fn force_external<'a>(
) -> fn(&'a mut std::collections::btree_set::Iter<'a, String>) -> Option<&'a String> {
    Iterator::next
}

fn main() {
    let mut s = BTreeSet::new();
    s.insert(black_box(String::from("a")));
    let _ = black_box(force_external());
    let d = use_dyn(black_box(&s));
    let _ = black_box(format!("{d:?}"));
    struct Wrapper<'a>(&'a BTreeSet<String>);
    impl fmt::Debug for Wrapper<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            use_entries_2(f, self.0)
        }
    }
    let _ = black_box(format!("{:?}", Wrapper(&s)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn btreeset_string_debug_formats_sorted_braced_entries() {
        let mut s = BTreeSet::new();
        assert_eq!(format!("{:?}", use_dyn(&s)), "{}");
        s.insert(String::from("beta"));
        s.insert(String::from("alpha"));
        assert_eq!(format!("{:?}", use_dyn(&s)), "{\"alpha\", \"beta\"}");
    }
}
