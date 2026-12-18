extern crate small_map;
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub type OptionalUnits = Option<u64>;
pub struct UnvalidatedHip3DeployerFee {
    pub scale: String,
    pub growth_mode: bool,
}
pub type DeployerFee = UnvalidatedHip3DeployerFee;
pub fn caps(v: Vec<(String, OptionalUnits)>) -> Option<small_map::SmallMap<String, OptionalUnits>> {
    small_map::build(v)
}
pub fn fees(v: Vec<(String, DeployerFee)>) -> Option<small_map::SmallMap<String, DeployerFee>> {
    small_map::build(v)
}
use alt_state_decode::votes::{
    ReferenceOracleScalar as Key, UnvalidatedReferenceOracleConfigChange as Value,
};
pub fn scalars(v: Vec<(Key, Value)>) -> Option<small_map::SmallMap<Key, Value>> {
    small_map::build(v)
}
#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct ReadPrecompileInput {
    input: Bytes,
    gas_limit: u64,
}

#[allow(dead_code)]
pub enum ReadPrecompileResult {
    Ok { gas_used: u64, bytes: Bytes },
    OutOfGas,
    Error,
    UnexpectedError,
}

use bytes::Bytes;
type Input = ReadPrecompileInput;
type Outcome = ReadPrecompileResult;
pub fn precompile(v: Vec<(Input, Outcome)>) -> Option<small_map::SmallMap<Input, Outcome>> {
    small_map::build(v)
}

const _: () = {
    assert!(size_of::<(String, OptionalUnits)>() == 40);
    assert!(size_of::<(String, DeployerFee)>() == 56);
    assert!(size_of::<(Key, Value)>() == 56);
    assert!(size_of::<(Input, Outcome)>() == 88);
};
