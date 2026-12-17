//! RE-010. Reverse lookup over the 30 fixed addresses of 0x4200a50 (name and
//! split inferred). 0x42009d0 keeps the Option<Known> byte (30 = None) as a phi
//! before its range test. With rustc 1.95.0 calling this function gives that
//! shape (as a let binding or as the matches! scrutinee), and so does the
//! inline find as the scrutinee; binding the inline find with let first does
//! not (the test folds into the loop exit). The verifier's negative control.
use super::keys::{address, Known, User};

pub fn known(user: &User) -> Option<Known> {
    (0..30).map(Known::at).find(|k| address(*k) == *user)
}
