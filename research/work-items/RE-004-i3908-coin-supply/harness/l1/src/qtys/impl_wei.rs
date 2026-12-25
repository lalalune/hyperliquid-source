//! Checked subtraction of `Wei`. The node reports the underflow at line 6, column 1 of this file.
use super::{Wei, quantity_alert};
use std::ops::Sub;
use std::panic::Location;

checked_sub!(Wei);
