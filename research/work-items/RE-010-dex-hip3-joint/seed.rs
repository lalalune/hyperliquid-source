use alt_state_decode::{
    dex::{Hip3DeployAction, Hip3Schema},
    L1Map, User,
};
use std::{collections::BTreeSet, hint::black_box, ptr::drop_in_place};
type Set = BTreeSet<User>;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)]
pub fn consume<I: IntoIterator>(items: I, each: fn(I::Item)) {
    for item in items {
        each(item);
    }
}
#[no_mangle]
pub fn keep() {
    black_box(L1Map::<Hip3DeployAction, Set>::from_unique_rows as *const ());
    black_box(consume::<std::collections::BTreeMap<usize, u64>> as *const ());
    black_box(consume::<Set> as *const ());
    black_box(drop_in_place::<Set> as *const ());
    black_box(drop_in_place::<Hip3Schema> as *const ());
}

use rmp_serde::decode::Error;
use serde::de::{value::SeqDeserializer, SeqAccess};
use std::iter::Copied;
use std::marker::PhantomData;
use std::slice::Iter;
type Seq<'a> = SeqDeserializer<Copied<Iter<'a, u8>>, Error>;
type Seed = PhantomData<Box<Hip3Schema>>;
type R = Result<Option<Box<Hip3Schema>>, Error>;
fn main() {
    keep();
    black_box(Set::append as *const ());
    black_box(std::collections::VecDeque::<Hip3Schema>::push_back as *const ());

    std::hint::black_box(wrap as *const ());

    let _ = std::hint::black_box(
        Seq::<'static>::next_element_seed::<Seed> as fn(&mut Seq<'static>, Seed) -> R,
    );
}
#[inline(never)]
fn wrap(arg: std::fmt::Arguments<'_>) -> Error {
    <Error as serde::de::Error>::custom(format_args!("invalid type {}", arg))
}
