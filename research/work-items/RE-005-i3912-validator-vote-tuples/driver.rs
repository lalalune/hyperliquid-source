use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    ValidatorL1Vote(ValidatorL1VoteAction),
    Retain(Retain),
}
pub struct Retain(&'static str, u64, bool);
impl Serialize for Retain {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeTupleVariant;
        let mut m = s.serialize_tuple_variant("Retain", 0, self.0, 2)?;
        m.serialize_field(&self.1)?;
        m.serialize_field(&self.2)?;
        m.end()
    }
}
#[derive(Serialize)]
pub enum ValidatorL1VoteAction {
    Q(User, bool),
    C(Unvalidated<TokenName>, User),
    P(UnvalidatedString, bool),
    G(Unvalidated<PerpCoin>, bool),
}
use node115_alt_trading_action_serialize::unvalidated::{Unvalidated, UnvalidatedString};
use node115_alt_trading_action_serialize::vote_global::{PerpCoin, TokenName, User};
#[cfg(owned)]
fn owned<T: Serialize>(a: &T) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    let mut s = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    a.serialize(&mut s)?;
    Ok(s.into_inner())
}
fn main() {
    #[cfg(owned)]
    black_box(owned::<Action> as fn(&Action) -> _);
    #[cfg(named)]
    black_box(rmp_serde::to_vec_named::<Action> as fn(&Action) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
}
