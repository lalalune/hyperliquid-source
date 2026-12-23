//! Layout L instance of the four-address link (0x55c1580): registry at +0x14d8, EVM state at +0x1c78.
use crate::err::L1Err;
use crate::link4::{check_l, Act, Link, ML, KECCAK_EMPTY};
use crate::link4map::{Entry, L1Map};
use std::hint::black_box;
crate::link4::link4_body!(link4_l, ML, check_l);
