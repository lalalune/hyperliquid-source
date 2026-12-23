use node115_alt_trading_action_serialize::{outcome::OutcomeDeployOperation, vote_global::*};
use serde::{ser::SerializeStructVariant, Serializer};
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
struct Bare;
impl serde_json::ser::Formatter for Bare {}
type S<'a, 'b> = &'a mut serde_json::Serializer<&'b mut Vec<u8>, Bare>;
use serde::Serialize;
struct Tagged;
impl Serialize for Tagged {
    fn serialize<T: Serializer>(&self, s: T) -> Result<T::Ok, T::Error> {
        black_box(
            T::serialize_newtype_variant::<Option<ValidatorL1VoteAction>> as fn(_, _, _, _, _) -> _,
        );
        s.serialize_unit()
    }
}
fn main() {
    black_box(
        serde::__private229::ser::serialize_tagged_newtype::<S, Tagged>
            as fn(_, _, _, _, _, _) -> _,
    );
    black_box(<OutcomeDeployOperation as serde::Serialize>::serialize::<S> as fn(_, _) -> _);
    black_box(Vec::<u64>::reserve as fn(_, usize));
}
use node115_alt_trading_action_serialize::{
    types::{Address, Text},
    unvalidated::{Unvalidated, UnvalidatedString},
};
use serde::ser::SerializeTupleVariant;
enum ValidatorL1VoteAction {
    D(Text),
    Q(User, bool),
    C(Unvalidated<TokenName>, User),
    P(UnvalidatedString, bool),
    G(Unvalidated<PerpCoin>, bool),
    O(OutcomeDeployOperation),
    E(Unvalidated<Token>, User, User, Address, Address),
}
impl Serialize for ValidatorL1VoteAction {
    #[inline(always)]
    fn serialize<T: Serializer>(&self, s: T) -> Result<T::Ok, T::Error> {
        const N: &str = "ValidatorL1VoteAction";
        macro_rules! pair {
            ($i:expr,$name:expr,$a:expr,$b:expr) => {{
                let mut r = s.serialize_tuple_variant(N, $i, $name, 2)?;
                r.serialize_field(&$a)?;
                r.serialize_field($b)?;
                r.end()
            }};
        }
        match self {
            Self::D(v) => s.serialize_newtype_variant(N, 0, "D", v),
            Self::Q(a, b) => pair!(1, "Q", a, b),
            Self::C(a, b) => pair!(2, "C", a, b),
            Self::P(a, b) => pair!(3, "P", a, b),
            Self::G(a, b) => pair!(4, "G", a, b),
            Self::O(v) => s.serialize_newtype_variant(N, 5, "O", v),
            Self::E(t, a, b, c, d) => {
                let r = s.serialize_struct_variant(N, 6, "E", 5)?;
                emit(r, &t, a, b, c, d)
            }
        }
    }
}

#[inline(never)]
fn address<A: SerializeStructVariant>(
    r: &mut A,
    key: &'static str,
    a: &Address,
) -> Result<(), A::Error> {
    r.serialize_field(key, a)
}

#[inline]
fn emit<R: SerializeStructVariant>(
    mut r: R,
    t: &&Unvalidated<Token>,
    a: &User,
    b: &User,
    c: &Address,
    d: &Address,
) -> Result<R::Ok, R::Error> {
    r.serialize_field("token", *t)?;
    r.serialize_field("technicalStaker", a)?;
    r.serialize_field("treasuryStaker", b)?;
    address(&mut r, "treasuryEvmAddress", c)?;
    address(&mut r, "evmRebalanceContract", d)?;
    Ok(r.close())
}
