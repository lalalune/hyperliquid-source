// Field order follows the archive block payload evidence for node #115.
use bytes::Bytes;
use serde::Deserialize;
use small_map::SmallMap;
use std::hint::black_box;

#[derive(Deserialize, Ord, PartialOrd, Eq, PartialEq)]
struct ReadPrecompileInput {
    input: Bytes,
    gas_limit: u64,
}

#[derive(Deserialize)]
#[allow(dead_code)]
enum ReadPrecompileResult {
    Ok { gas_used: u64, bytes: Bytes },
    OutOfGas,
    Error,
    UnexpectedError,
}

type Results = SmallMap<ReadPrecompileInput, ReadPrecompileResult>;
type Calls = SmallMap<[u8; 20], Results>;

const _: () = assert!(size_of::<([u8; 20], Results)>() == 56);
const _: () = assert!(size_of::<(ReadPrecompileInput, ReadPrecompileResult)>() == 88);

#[inline(never)]
pub fn exercise(data: &[u8]) {
    drop(black_box(rmp_serde::from_slice::<Calls>(data)));
}
