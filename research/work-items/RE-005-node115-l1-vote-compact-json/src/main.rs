//! Root for the serializer and filler that sets the weight of codegen units. Nothing here is run.
mod text;
mod vote;
use actions::{unit::{Address, EthTxHash, OutcomeDeployOperation, Token}, vg::{Unvalidated, User}};
use serde::{Serialize, Serializer};
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;

/// Other users of the wrappers of addresses and tokens, as in the node.
#[derive(Serialize)]
struct Fields { x: Token, a: Address, u: User, v: User }
/// A second user of the hex writer, as in the node.
#[derive(Serialize)]
struct Hashes { a: EthTxHash, b: EthTxHash }
#[derive(Serialize)]
enum Variants { V(actions::vg::ValidatorL1VoteAction), X { a: Address, u: User }, Y { a: Address, t: Unvalidated<Token> } }
/// A second user of the string writer, as in the node.
fn text(v: &std::fmt::Arguments, s: Json) -> serde_json::Result<()> { s.collect_str(v) }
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

fn main() {
    black_box(text as fn(&_, _) -> _);
    black_box(words as fn(&mut _, _));
    black_box(serde_json::to_vec::<Variants> as *const ());
    black_box(serde_json::to_vec::<Fields> as *const ());
    black_box(serde_json::to_vec::<Hashes> as *const ());
    black_box(actions::vg::ValidatorL1VoteAction::serialize::<Json> as *const ());
    black_box(OutcomeDeployOperation::serialize::<Json> as *const ());
    black_box(vote::ValidatorL1VoteAction::serialize::<Json> as *const ());
    fillers!(vote::ValidatorL1VoteAction: 0 1 2 3);
    fillers!(text::UnvalidatedText: 0 1);
    fillers!(Address: 0);
    fillers!(User: 0);
}
