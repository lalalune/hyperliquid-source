//! An enum with tuple variants: a second user of the tuple variant helpers, away from the key.
use crate::kinds::{PriceKind, SpecialPrice};
use serde::Serialize;
#[derive(Serialize)] pub enum OtherKey { Pair(PriceKind, PriceKind), Triple(SpecialPrice, SpecialPrice, PriceKind), Empty() }
