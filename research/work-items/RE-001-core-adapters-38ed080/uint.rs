use ruint::aliases::U256;
use std::fmt::{Debug, Formatter, Result};
#[unsafe(no_mangle)]
static FMT: fn(&&'static &'static U256, &mut Formatter<'_>) -> Result = <&&U256 as Debug>::fmt;
#[unsafe(no_mangle)]
static DIRECT: fn(&U256, &mut Formatter<'_>) -> Result = <U256 as Debug>::fmt;
