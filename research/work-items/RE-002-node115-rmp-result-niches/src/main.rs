//! Layout probes for Rust Result drop glue. These are representative payloads.
use rmp_serde::decode::Error;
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

#[no_mangle]
pub static DIO: unsafe fn(*mut std::io::Error) = drop_in_place;

fn main() {
    // Taking addresses keeps the payload and I/O drops callable out of line.
    std::hint::black_box((D1, D13, D20, DIO, DA, DB, DC));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::ManuallyDrop;

    fn exercise<T>(value: Result<T, Error>, destroy: unsafe fn(*mut Result<T, Error>)) {
        let mut value = ManuallyDrop::new(value);
        // SAFETY: the initialized value is owned here. ManuallyDrop prevents a second drop.
        unsafe { destroy(&mut *value) }
    }

    #[test]
    fn cleanup_branches() {
        let bad = rmp_serde::from_slice::<u64>(&[]).unwrap_err();
        assert!(matches!(&bad, Error::InvalidMarkerRead(_)));
        exercise(Err(bad), D1);
        exercise(
            Err(Error::InvalidDataRead(std::io::Error::other("probe"))),
            D13,
        );
        exercise(Err(Error::Uncategorized(String::from("probe"))), D20);
        exercise(Err(Error::Syntax(String::new())), D1);
        exercise(Err(Error::OutOfRange), D13);
        exercise(Err(Error::DepthLimitExceeded), D20);
        exercise(Ok(A::E), D1);
        exercise(Ok(B::Q), D13);
        exercise(Ok(C::X), D20);
        exercise(
            Ok(A::Items(
                vec![vec![String::from("probe")]],
                BTreeMap::new(),
                VecDeque::new(),
            )),
            D1,
        );
    }
}
