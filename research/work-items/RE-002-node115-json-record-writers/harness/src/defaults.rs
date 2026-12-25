//! The skip test of defaulted fields has a module of its own, so that it is compiled apart from the writers that call it.
pub fn is_default<T: Default + PartialEq>(v: &T) -> bool { *v == T::default() }
