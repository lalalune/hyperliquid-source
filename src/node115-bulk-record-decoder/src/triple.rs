//! Standalone caller reconstruction over the packet-pinned single-record crate.
use node115_bulk_record_decoder::{Error, Record, decode_prefix};
extern crate alloc;
use alloc::boxed::Box;

/// State after the fixed three-record arm at #115 0x4e05c10.
/// No partially filled array escapes on error.
#[derive(Debug, PartialEq, Eq)]
pub struct TripleOutcome<'a> {
    pub result: Result<Box<[Record; 3]>, Error>,
    pub remaining: &'a [u8],
    pub charged: u64,
}

/// Start after the enclosing variant selector. There is no array length or
/// up-front array charge. Each call inherits even the preceding cursor's tail.
pub fn decode_triple_prefix(
    mut input: &[u8],
    limit: Option<u64>,
    mut charged: u64,
) -> TripleOutcome<'_> {
    let mut next = || {
        let out = decode_prefix(input, limit, charged);
        input = out.remaining;
        charged = out.charged;
        out.result
    };
    let result = (|| Ok(Box::new([next()?, next()?, next()?])))();
    TripleOutcome {
        result,
        remaining: input,
        charged,
    }
}
