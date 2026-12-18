// SPDX-License-Identifier: MIT
// Independent caller reconstruction. Names for the three handle words are
// deliberately opaque: the concrete closure/return types are not recovered.
use std::num::NonZeroUsize;
#[derive(Debug, PartialEq)]
pub struct Handle { pub owner: NonZeroUsize, pub word1: usize, pub word2: usize }
type Inner = (NonZeroUsize, usize, usize);
#[cfg(not(test))]
unsafe extern "Rust" {
    fn builder_boundary(name: Option<String>, stack: Option<usize>, hooks: bool,
        scope: *const (), capture: usize) -> Result<Inner, std::io::Error>;
}
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe fn recovered(capture: usize) -> Handle {
    let (owner, word1, word2) = unsafe {
        builder_boundary(None, None, false, std::ptr::null(), capture)
    }.expect("failed to spawn thread");
    Handle { owner, word1, word2 }
}

// The test boundary never spawns or calls OS functions. Its synthetic replies
// exercise only the observed caller contract, not the unrecovered builder.
#[cfg(test)]
unsafe fn builder_boundary(name: Option<String>, stack: Option<usize>, hooks: bool,
    scope: *const (), capture: usize) -> Result<Inner, std::io::Error> {
    assert!(name.is_none() && stack.is_none() && !hooks && scope.is_null());
    match capture {
        0 => Err(std::io::Error::from_raw_os_error(11)),
        2 => Err(std::io::Error::other(tests::CountedError)),
        3 => panic!("builder boundary unwind"),
        n => Ok((NonZeroUsize::new(n).unwrap(), !n, n.rotate_left(31))),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    #[derive(Debug)] pub struct CountedError;
    impl std::fmt::Display for CountedError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("boundary error") }
    }
    impl std::error::Error for CountedError {}
    impl Drop for CountedError { fn drop(&mut self) { DROPS.fetch_add(1, Ordering::SeqCst); } }
    fn panic_text(p: Box<dyn std::any::Any + Send>) -> String {
        if let Some(s) = p.downcast_ref::<String>() { s.clone() }
        else { p.downcast_ref::<&str>().unwrap().to_string() }
    }
    #[test] fn success_word_boundaries() {
        for n in [1, 4, (1usize << 63)-1, 1usize << 63, usize::MAX] {
            let h = unsafe { recovered(n) };
            assert_eq!(h, Handle { owner: NonZeroUsize::new(n).unwrap(), word1: !n, word2: n.rotate_left(31) });
        }
    }
    #[test] fn os_error_panics_with_observed_prefix() {
        let p = std::panic::catch_unwind(|| unsafe { recovered(0) }).unwrap_err();
        assert!(panic_text(p).starts_with("failed to spawn thread: "));
    }
    #[test] fn owned_error_is_dropped_once_during_unwind() {
        DROPS.store(0, Ordering::SeqCst);
        let p = std::panic::catch_unwind(|| unsafe { recovered(2) }).unwrap_err();
        assert!(panic_text(p).contains("CountedError"));
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
    }
    #[test] fn builder_unwind_propagates_without_expect() {
        let p = std::panic::catch_unwind(|| unsafe { recovered(3) }).unwrap_err();
        assert_eq!(panic_text(p), "builder boundary unwind");
    }
    #[test] fn result_niche_layout() {
        assert_eq!(std::mem::size_of::<Result<Inner,std::io::Error>>(), 24);
        let ok = Ok::<Inner,std::io::Error>((NonZeroUsize::new(1).unwrap(), 7, 9));
        let err = Err::<Inner,_>(std::io::Error::from_raw_os_error(11));
        // Only the initialized first word is inspected; unused Err bytes are not read.
        unsafe {
            assert_eq!(*(&ok as *const _ as *const usize), 1);
            assert_eq!(*(&err as *const _ as *const usize), 0);
        }
    }
}
