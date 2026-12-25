//! The difference of two token amounts.
use super::Wei;
use outside::overflow;
use std::{ops::{Sub, SubAssign}, panic::Location};

take!(Wei);
