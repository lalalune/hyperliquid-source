//! File names of a set of paths.
use std::collections::BTreeSet;
use std::path::Path;

/// The node allocates through prefixed jemalloc. Only the calls matter here.
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    use std::hint::unreachable_unchecked;

    unsafe extern "C" {
        fn _rjem_malloc(size: usize) -> *mut u8;
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    struct Jemalloc;

    fn flags(layout: Layout) -> i32 {
        if layout.align() <= 16 && layout.align() <= layout.size() { 0 } else { layout.align().trailing_zeros() as i32 }
    }

    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe {
                match (layout.size(), flags(layout)) {
                    (0, _) => unreachable_unchecked(),
                    (size, 0) => _rjem_malloc(size),
                    (size, flags) => _rjem_mallocx(size, flags),
                }
            }
        }
        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe {
                if layout.size() == 0 || ptr.is_null() {
                    unreachable_unchecked()
                }
                _rjem_sdallocx(ptr, layout.size(), flags(layout))
            }
        }
        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            unsafe { _rjem_rallocx(ptr, size, flags(layout)) }
        }
    }

    #[global_allocator]
    static JEMALLOC: Jemalloc = Jemalloc;
}

fn last_component<P: AsRef<Path> + ?Sized>(path: &P) -> Option<&str> {
    path.as_ref().file_name()?.to_str()
}

/// The last component of a path, or the whole path if it has none in UTF-8.
fn file_name<P: AsRef<str> + AsRef<Path> + ?Sized>(path: &P) -> &str {
    last_component(path).unwrap_or_else(|| path.as_ref())
}

#[unsafe(no_mangle)]
pub fn file_names(paths: BTreeSet<String>) -> BTreeSet<String> {
    paths.into_iter().map(|path| file_name(&path).to_string()).collect()
}

/// Not part of the node. A second user of the set iterator keeps it out of line.
#[unsafe(no_mangle)]
pub fn words(line: &str) -> BTreeSet<String> {
    line.split(' ').map(String::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(paths: &[&str]) -> Vec<String> {
        file_names(paths.iter().map(|path| path.to_string()).collect()).into_iter().collect()
    }

    #[test]
    fn keeps_the_last_component() {
        assert_eq!(names(&["/a/b/c", "d/e/", "f", "/g/./"]), ["c", "e", "f", "g"]);
    }

    #[test]
    fn keeps_paths_without_a_name() {
        assert_eq!(names(&["", "/", "..", "a/..", "/x/../"]), ["", "..", "/", "/x/../", "a/.."]);
    }

    #[test]
    fn merges_equal_names_and_keeps_order() {
        assert_eq!(names(&["/z/k", "/a/k", "/a/j", "é/ü"]), ["j", "k", "ü"]);
        assert!(names(&[]).is_empty());
        let paths: BTreeSet<String> = (0..500).map(|i| format!("/{}/{i:03}", i % 7)).collect();
        assert!(file_names(paths).into_iter().eq((0..500).map(|i| format!("{i:03}"))));
    }
}
