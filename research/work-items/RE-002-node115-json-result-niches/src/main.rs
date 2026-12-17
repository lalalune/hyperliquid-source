//! Layout probes for Rust Result drop glue. These are representative payloads.
use serde_json::Error;
use std::collections::{BTreeMap, VecDeque};
use std::ptr::drop_in_place;

#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

macro_rules! cases {
    ($ty:ident, $name:ident, $payload:ident, $($variant:ident),+) => {
        pub enum $ty {
            Items(Vec<Vec<String>>, BTreeMap<String, String>, VecDeque<String>),
            $($variant,)+
        }
        #[no_mangle]
        pub static $name: unsafe fn(*mut Result<$ty, Error>) = drop_in_place;
        #[no_mangle]
        pub static $payload: unsafe fn(*mut $ty) = drop_in_place;
    };
}

cases!(A, D1, DA, E);
cases!(B, D13, DB, E, F, G, H, I, J, K, L, M, N, O, P, Q);
cases!(C, D20, DC, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V, W, X);

#[inline(never)]
fn roundtrip(buf: &[u8]) -> serde_json::Result<Vec<u8>> {
    let v: serde_json::Value = serde_json::from_slice(buf)?;
    serde_json::to_vec_pretty(&v)
}
fn main() {
    let _ = std::hint::black_box(roundtrip(std::hint::black_box(b"[]")));
    // Keep each payload's destructor addressable.
    std::hint::black_box((D1, D13, D20, DA, DB, DC));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::ManuallyDrop;

    fn exercise<T>(value: Result<T, Error>, destroy: unsafe fn(*mut Result<T, Error>)) {
        let mut owned = ManuallyDrop::new(value);
        // SAFETY: the value is initialized and uniquely owned here. ManuallyDrop prevents a second drop.
        unsafe { destroy(&mut *owned) }
    }

    #[test]
    fn cleanup() {
        exercise(Ok(B::Q), D13);
        exercise(Ok(C::X), D20);
        exercise(
            Ok(B::Items(
                vec![vec![String::from("test")]],
                BTreeMap::new(),
                VecDeque::new(),
            )),
            D13,
        );
        exercise(Err(roundtrip(b"[").unwrap_err()), D20);
        exercise(Err(Error::io(std::io::Error::other("test"))), D13);
        assert!(roundtrip(b"[0]").is_ok());
    }
}
