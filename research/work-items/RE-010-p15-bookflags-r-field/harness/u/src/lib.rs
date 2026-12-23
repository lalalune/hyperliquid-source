//! Predicates used by skip_serializing_if, compiled in their own crate.
pub fn is_default<T: Default + PartialEq>(t: &T) -> bool {
    *t == T::default()
}
