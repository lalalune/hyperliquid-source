//! `Visitor::expecting` of the enum GrowthMode, as serde derives it, with its own text. No dependencies.
//! rustc 1.95.0 -Copt-level=3 -Coverflow-checks=yes -Clto=thin, as RE-001-node115-five-expecting-texts, which did not have this type.
#![forbid(unsafe_code)]
use std::fmt::{Formatter, Result};

#[inline(never)]
pub fn growth_mode(_visitor: &(), formatter: &mut Formatter<'_>) -> Result {
    formatter.write_str("enum GrowthMode")
}

fn main() {
    let table: &[fn(&(), &mut Formatter<'_>) -> Result] = &[growth_mode];
    std::hint::black_box(&table);
}
