//! Root for the serializers and filler that sets the weight of codegen units. Nothing here is run.
//! `--cfg second` gives the copy in the crate at 0x3000000, whose helpers have other users.
#![allow(dead_code)]
mod text;
mod vote;
use actions::{unit::{Address, EthTxHash, OutcomeDeployOperation, Token}, vg::{Unvalidated, User}};
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Pretty<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;

/// Other users of the wrappers of addresses and tokens, as in the node.
#[derive(Serialize)]
struct Fields { #[cfg(not(second))] x: Token, a: Address, u: User, v: User }
/// A second user of the hex writer, as in the node.
#[derive(Serialize)]
struct Hashes { a: EthTxHash, b: EthTxHash }
#[derive(Serialize)]
enum Variants { #[cfg(not(second))] V(actions::vg::ValidatorL1VoteAction), X { a: Address, u: User }, Y { a: Address, #[cfg(not(second))] t: Unvalidated<Token> } }
/// A second user of the string writer, as in the node.
fn text(v: &std::fmt::Arguments, s: Json) -> serde_json::Result<()> { s.collect_str(v) }
fn ptext(v: &std::fmt::Arguments, s: Pretty) -> serde_json::Result<()> { s.collect_str(v) }
/// Another writer of the deployment vote, as `serialize_newtype_variant` has in the node.
#[derive(Serialize)]
enum Deploys { O(OutcomeDeployOperation), Bb(OutcomeDeployOperation), Ccc(OutcomeDeployOperation) }
#[derive(Serialize)]
enum Tuples { Aa(User, bool), Bbb(User, bool), Dddd(User, bool) }
#[derive(Serialize)]
enum Structs { Aa { #[cfg(not(second))] a: Unvalidated<Token>, b: User, c: User, d: Address, e: Address }, Bbb { #[cfg(not(second))] a: Unvalidated<Token>, b: User, c: User, d: Address, e: Address } }
type PrettyFields<'a> = serde_json::ser::Compound<'a, &'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'a>>;
/// Callers for which neither the name of the variant nor the number of fields is a constant.
#[cfg(second)]
fn open_tuple<'a>(s: Pretty<'a>, v: &'static str, n: usize) -> serde_json::Result<PrettyFields<'a>> { s.serialize_tuple_variant("", 0, v, n) }
#[cfg(second)]
fn open_struct<'a>(s: Pretty<'a>, v: &'static str, n: usize) -> serde_json::Result<PrettyFields<'a>> { s.serialize_struct_variant("", 0, v, n) }
/// Second element layout for `RawVecInner::reserve`: the node reserves for more than bytes.
fn words(v: &mut Vec<u32>, n: usize) { v.reserve(n) }

macro_rules! steps {
    ($w:ident 0) => { for i in 0..16 { $w[i] = $w[i].wrapping_mul($w[(i + 7) & 15] | 1).rotate_left(i as u32) ^ $w[(i + 3) & 15]; } };
    ($w:ident 1) => { steps!($w 0); steps!($w 0); steps!($w 0); steps!($w 0); };
    ($w:ident 2) => { steps!($w 1); steps!($w 1); steps!($w 1); steps!($w 1); };
    ($w:ident 3) => { steps!($w 2); steps!($w 2); steps!($w 2); steps!($w 2); };
}
/// Filler. A method belongs to the codegen unit of the module of its type.
trait Weight {
    #[inline(never)]
    fn weigh<const K: u64>(w: &mut [u64; 16]) { w[0] ^= K; steps!(w 3); }
}
macro_rules! fillers {
    ($t:ty: $($k:literal)*) => { black_box::<&[fn(&mut [u64; 16])]>(&[$(<$t as Weight>::weigh::<$k>),*]); };
}
impl Weight for vote::ValidatorL1VoteAction {}
impl Weight for text::UnvalidatedText {}
impl Weight for Address {}
impl Weight for User {}
impl Weight for std::alloc::System {}

fn main() {
    black_box(text as fn(&_, _) -> _);
    black_box(ptext as fn(&_, _) -> _);
    black_box(serde_json::to_vec_pretty::<Deploys> as *const ());
    black_box(serde_json::to_vec_pretty::<Tuples> as *const ());
    black_box(serde_json::to_vec_pretty::<Structs> as *const ());
    #[cfg(second)]
    {
        black_box(open_tuple as fn(_, _, _) -> _);
        black_box(open_struct as fn(_, _, _) -> _);
    }
    // Only for `User`: with both addresses taken, LLVM merges this with the equal function for `Address`.
    black_box(<PrettyFields as serde::ser::SerializeStructVariant>::serialize_field::<User> as fn(&mut _, _, &_) -> _);
    black_box(words as fn(&mut _, _));
    black_box(serde_json::to_vec::<Variants> as *const ());
    black_box(serde_json::to_vec::<Fields> as *const ());
    black_box(serde_json::to_vec::<Hashes> as *const ());
    #[cfg(not(second))]
    black_box(actions::vg::ValidatorL1VoteAction::serialize::<Json> as *const ());
    black_box(OutcomeDeployOperation::serialize::<Json> as *const ());
    black_box(vote::ValidatorL1VoteAction::serialize::<Json> as *const ());
    black_box(serde_json::to_vec_pretty::<Variants> as *const ());
    black_box(serde_json::to_vec_pretty::<Fields> as *const ());
    black_box(serde_json::to_vec_pretty::<Hashes> as *const ());
    #[cfg(not(second))]
    black_box(actions::vg::ValidatorL1VoteAction::serialize::<Pretty> as *const ());
    black_box(OutcomeDeployOperation::serialize::<Pretty> as *const ());
    black_box(vote::ValidatorL1VoteAction::serialize::<Pretty> as *const ());
    #[cfg(not(second))]
    {
        fillers!(vote::ValidatorL1VoteAction: 0 1 2 3);
        fillers!(text::UnvalidatedText: 0 1 2 3 4 5);
        fillers!(User: 0 1 2 3);
        fillers!(std::alloc::System: 0 1 2 3);
    }
    #[cfg(second)]
    {
        fillers!(text::UnvalidatedText: 0 1);
        fillers!(Address: 0 1);
        fillers!(User: 0 1 2 3);
        fillers!(std::alloc::System: 0 1);
    }
}
