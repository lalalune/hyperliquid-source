use alt_state_decode::dex::Hip3Schema;
use rmp_serde::decode::Error;
use serde::de::{value::SeqDeserializer, SeqAccess};
use std::iter::Copied;
use std::marker::PhantomData;
use std::slice::Iter;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Seq<'a> = SeqDeserializer<Copied<Iter<'a, u8>>, Error>;
type Seed = PhantomData<Box<Hip3Schema>>;
type R = Result<Option<Box<Hip3Schema>>, Error>;
fn main() {
    let _ = std::hint::black_box(
        Seq::<'static>::next_element_seed::<Seed> as fn(&mut Seq<'static>, Seed) -> R,
    );
}
