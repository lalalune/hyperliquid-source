use alloy_primitives::Bytes;
use jsonrpsee_core::__reexports::{log_fail_parse, log_fail_parse_as_object};
use jsonrpsee_types::{params::ParamsSequence, ErrorObjectOwned, Params};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Retain independently callable functions without executing the dependency paths.
// The single-parameter entry also exercises the shared error conversion in this build.
fn main() {
    black_box(log_fail_parse as fn(&str, &str, &ErrorObjectOwned, bool));
    black_box(log_fail_parse_as_object as fn(&ErrorObjectOwned));
    black_box(
        ParamsSequence::next::<Bytes>
            as fn(&mut ParamsSequence<'static>) -> Result<Bytes, ErrorObjectOwned>,
    );
    black_box(
        Params::one::<Bytes> as fn(&'static Params<'static>) -> Result<Bytes, ErrorObjectOwned>,
    );
}
