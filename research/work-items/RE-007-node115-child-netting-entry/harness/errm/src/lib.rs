// SPDX-License-Identifier: MIT
//! Error layout: the model of RE-005 / RE-001-i3925-vaults-error-drop (112 bytes, 418 variants). Names are numbers.
include!("tags.rs");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[rustfmt::skip]
pub enum Code { C0, C1, C2, C3, C4, C5, C6, C7, C8, C9, C10, C11, C12, C13, C14, C15, C16 }
impl std::fmt::Debug for Error {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("error")
    }
}
