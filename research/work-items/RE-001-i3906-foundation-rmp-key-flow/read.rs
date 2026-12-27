use alt_state_decode::{CValidator, L1Map, User};
use rowlib::{EvmUserState, PublisherVisorVersionReport};
use serde::Deserialize;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Reader<'a> = rmp_serde::Deserializer<rmp_serde::decode::ReadRefReader<'a, [u8]>>;
fn read<'a, T: Deserialize<'a>>(d: &mut Reader<'a>) -> Result<T, rmp_serde::decode::Error> {
    T::deserialize(d)
}
fn main() {
    black_box(read::<L1Map<CValidator, PublisherVisorVersionReport>> as *const ());
    black_box(read::<L1Map<User, EvmUserState>> as *const ());
}
