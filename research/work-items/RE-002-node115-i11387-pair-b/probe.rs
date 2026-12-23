// MIT. Request real monomorphizations only. The second visitor keeps invalid_type polymorphic.
use primitive_types::{H256, U128, U256};
use serde::{__private229::de::ContentDeserializer, Deserialize};
type D<'a> = ContentDeserializer<'a, rmp_serde::decode::Error>;
#[no_mangle]
pub static U256_READ: fn(D<'static>) -> Result<U256, rmp_serde::decode::Error> = U256::deserialize;
#[no_mangle]
pub static H256_READ: fn(D<'static>) -> Result<H256, rmp_serde::decode::Error> = H256::deserialize;
#[no_mangle]
pub static U128_READ: fn(D<'static>) -> Result<U128, rmp_serde::decode::Error> = U128::deserialize;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
pub static BOOL_READ: fn(D<'static>) -> Result<bool, rmp_serde::decode::Error> = bool::deserialize;
