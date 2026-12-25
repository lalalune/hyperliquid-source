//! The skip test of defaulted fields, in a module of its own.
pub fn is_default<T: Default + PartialEq>(value: &T) -> bool { *value == T::default() }
#[cfg(w_def)] weight!(heavy);
