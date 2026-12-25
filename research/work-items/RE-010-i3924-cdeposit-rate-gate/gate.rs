//! The class rule in its own codegen unit. ThinLTO inlines it.
use crate::types::*;

pub fn allowed(s: &State, class: Class) -> bool {
    if class == Class::E { s.portfolio == 1 } else { s.unified & 1 != 0 || class < Class::D }
}
