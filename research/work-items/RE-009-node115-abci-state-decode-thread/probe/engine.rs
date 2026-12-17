//! The thread starters under test are `s_load`, `s_upload`, `s_copy` and `s_forever`, one per build.
//! Everything else only shapes the code generation units: #115 keeps the std generics next to other
//! users of `io::Error` and `Option<String>`.
pub use up::*;

/// Plain arithmetic that stands for the other code of the crate.
macro_rules! filler {
    ($name:ident, $n:literal: $($j:literal)*) => {
        #[inline(never)]
        pub fn $name(a: &mut [u64; 64], k: u64) {
            $(a[(a[$j] ^ k).wrapping_mul(2 * $j + 3) as usize % 64] = a[($j * 7 + $n) % 64].rotate_left((a[($j * 5) % 64] % 63) as u32) ^ ($j * $n + 1);)*
        }
    };
}

pub mod spawn {
    use std::sync::Arc;
    use up::*;
    #[cfg(not(load))]
    #[inline(never)]
    pub fn start(shared: &Arc<Shared>, flag: bool) {
        let shared = shared.clone();
        std::thread::spawn(move || maintain(shared, flag));
    }
    #[inline(never)]
    pub fn two(s: &Arc<Shared>, t: &Arc<Shared>) {
        let (s, t) = (s.clone(), t.clone());
        std::thread::spawn(move || { maintain(s, true); maintain(t, false) });
    }
    #[inline(never)]
    pub fn text(s: String) { std::thread::spawn(move || drop(s)); }
    #[inline(never)]
    pub fn named(s: String, a: Arc<Shared>) {
        std::thread::Builder::new().name(s).spawn(move || maintain(a, true)).unwrap();
    }
    #[cfg(load)]
    #[inline(never)]
    pub fn s_load(p: Vec<u8>) -> std::thread::JoinHandle<Loaded> { std::thread::spawn(move || give_back(p)) }
    #[cfg(upload)]
    #[inline(never)]
    pub fn s_upload(p: String, a: u64, c: u64) { std::thread::spawn(move || upload(p, a, c)); }
    #[cfg(copy)]
    #[inline(never)]
    pub fn s_copy(p: String, q: String) { std::thread::spawn(move || copy(p, q)); }
    #[cfg(forever)]
    #[inline(never)]
    pub fn s_forever(s: Arc<Shared>) { std::thread::spawn(move || forever(s)); }
    filler!(filler0, 0: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59);
    #[cfg(not(copy))]
    filler!(filler1, 1: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59);
}

pub mod unit {
    use std::{any::Any, error::Error, io};
    #[inline(never)]
    pub fn boxed_error(e: io::Error) -> Box<dyn Error + Send + Sync> { Box::new(e) }
    #[inline(never)]
    pub fn boxed_name(c: Option<String>) -> Box<dyn Any> { Box::new(c) }
    filler!(filler2, 0: 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59);
}
